"""LangGraph StateGraph orchestrator coordinating AEGIS's 6 defensive AI agents."""

from __future__ import annotations

import copy
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any

from langgraph.graph import END, START, StateGraph

from app.agents.schemas import AgentInput
from app.agents.threat_intel_agent import LocalJsonThreatIntelAdapter
from app.config.logging_config import get_logger, redact_sensitive_text
from app.core.exceptions import (
    AgentError,
    InvestigationLoopError,
    InvestigationTimeoutError,
    MLError,
    ModelCompatibilityError,
    OrchestrationError,
    WorkerCancelledError,
)
from app.database.database import DatabaseManager
from app.orchestration.schemas import ConsolidatedInvestigationResult, InvestigationRequest
from app.orchestration.state import InvestigationState
from app.services.agent_service import AgentService
from app.services.ml_service import MLService

logger = get_logger("orchestration.graph")

ProgressCallback = Callable[[int, str], None]

_PRESETS: dict[str, tuple[str, ...]] = {
    "full_investigation": (
        "ml_inference",
        "threat_detection",
        "network_monitoring",
        "log_analysis",
        "threat_intelligence",
        "investigation",
        "incident_response",
    ),
    "network_triage": (
        "network_monitoring",
        "threat_intelligence",
        "investigation",
        "incident_response",
    ),
    "ml_threat_audit": (
        "ml_inference",
        "threat_detection",
        "threat_intelligence",
        "investigation",
        "incident_response",
    ),
    "log_audit": (
        "log_analysis",
        "investigation",
        "incident_response",
    ),
    "ioc_enrichment": (
        "threat_intelligence",
        "investigation",
        "incident_response",
    ),
}


class InvestigationOrchestrator:
    """Compiles and runs a conditional LangGraph StateGraph over Phase 4 agents."""

    def __init__(
        self,
        *,
        agent_service: AgentService,
        database: DatabaseManager,
        ml_service: MLService,
        log_file: Path,
        correlation_service: Any | None = None,
    ) -> None:
        self._agent_service = agent_service
        self._database = database
        self._ml_service = ml_service
        self._log_file = Path(log_file)
        self._correlation_service = correlation_service

    def inspect_available_context(self, request: InvestigationRequest) -> dict[str, Any]:
        """Inspect real local AEGIS stores so the supervisor skips missing inputs cleanly."""
        overview = self._database.get_network_overview()
        models = self._ml_service.list_models(limit=50)
        validated_models = [m for m in models if m.validation_status == "validated"]
        db_events = self._database.fetch_recent_events(limit=10)
        ti_path = self._agent_service.get_local_intel_feed_path()
        local_ti_count = 0
        if ti_path.exists():
            adapter = LocalJsonThreatIntelAdapter(ti_path, allowed_dir=ti_path.parent)
            local_ti_count = adapter.indicator_count

        explicit_inds = list(request.indicators)
        if request.focus_indicator and request.focus_indicator not in explicit_inds:
            explicit_inds.append(request.focus_indicator)

        return {
            "flows_count": int(overview.get("total_flows", 0)),
            "captures_count": int(overview.get("capture_count", 0)),
            "models_total": len(models),
            "validated_models_count": len(validated_models),
            "log_exists": self._log_file.exists() and self._log_file.is_file(),
            "db_events_count": len(db_events),
            "local_ti_feed_count": local_ti_count,
            "explicit_indicators_count": len(explicit_inds),
        }

    def run(
        self,
        request: InvestigationRequest,
        *,
        investigation_uid: str,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
        partial_state_sink: dict[str, Any] | None = None,
    ) -> ConsolidatedInvestigationResult:
        """Build, compile, and run a bounded LangGraph StateGraph investigation."""
        started_dt = datetime.now(UTC)
        t0 = time.perf_counter()
        context_snapshot = self.inspect_available_context(request)

        if progress_callback:
            progress_callback(8, "[Supervisor] Inspecting local telemetry, ML, log & TI posture...")

        graph = self._compile_graph(
            request=request,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
            partial_state_sink=partial_state_sink,
        )

        initial_inds = list(request.indicators)
        if request.focus_indicator and request.focus_indicator not in initial_inds:
            initial_inds.append(request.focus_indicator)

        init_state: InvestigationState = {
            "investigation_uid": investigation_uid,
            "request": request.model_dump(),
            "available_context": context_snapshot,
            "next_node": "supervisor",
            "step_count": 0,
            "max_steps": request.max_steps,
            "started_monotonic": t0,
            "timeout_sec": request.timeout_sec,
            "second_pass_requested": False,
            "checked_indicators": [],
            "discovered_indicators": initial_inds,
            "followup_indicators": [],
            "executed_agents": [],
            "skipped_agents": [],
            "supervisor_decisions": [],
            "execution_sequence": [],
            "agent_results": {},
            "raw_findings": [],
            "evidence_refs": [],
            "correlated_findings": [],
            "recommendations": [],
            "missing_evidence": [],
            "ml_completed": False,
            "selected_model": {},
            "evaluated_flow_count": 0,
            "suspicious_flow_count": 0,
            "prediction_summary": {},
            "correlated_entities": [],
            "confidence_assessment": {},
            "timeline": [],
            "epistemic_sections": {},
            "shared_blackboard": {},
            "contradictions": [],
            "status": "running",
            "consolidated_summary": "",
            "llm_used": False,
            "llm_model": None,
            "warnings": [],
            "error_message": None,
        }

        recursion_limit = max(25, request.max_steps * 3 + 10)
        try:
            final_state = graph.invoke(
                init_state,
                config={"recursion_limit": recursion_limit},
            )
        except WorkerCancelledError:
            raise
        except (InvestigationTimeoutError, InvestigationLoopError, OrchestrationError):
            raise
        except Exception as exc:
            logger.exception("LangGraph execution failed for %s", investigation_uid)
            raise OrchestrationError(f"LangGraph orchestration failed: {exc}") from exc

        completed_dt = datetime.now(UTC)
        duration = round(max(0.0, time.perf_counter() - t0), 4)
        status = str(final_state.get("status", "completed"))

        if status == "cancelled":
            raise WorkerCancelledError(
                str(final_state.get("error_message") or "Investigation cancelled by analyst.")
            )
        if status == "timed_out":
            raise InvestigationTimeoutError(
                str(final_state.get("error_message") or "Investigation exceeded time budget.")
            )

        if progress_callback:
            progress_callback(100, f"[Supervisor] Investigation {investigation_uid} finalized.")

        sel_model = final_state.get("selected_model") or {}
        return ConsolidatedInvestigationResult(
            investigation_uid=investigation_uid,
            status=status,
            title=request.title,
            request_type=request.request_type,
            steps_executed=int(final_state.get("step_count", 0)),
            max_steps=request.max_steps,
            available_context=final_state.get("available_context", context_snapshot),
            execution_sequence=final_state.get("execution_sequence", []),
            supervisor_decisions=final_state.get("supervisor_decisions", []),
            agent_results=final_state.get("agent_results", {}),
            evidence_refs=final_state.get("evidence_refs", []),
            correlated_findings=final_state.get("correlated_findings", []),
            recommendations=final_state.get("recommendations", []),
            missing_evidence=final_state.get("missing_evidence", []),
            model_id=sel_model.get("model_id"),
            model_name=sel_model.get("model_name"),
            model_version=sel_model.get("model_version"),
            selected_model=sel_model,
            evaluated_flow_count=int(final_state.get("evaluated_flow_count", 0)),
            suspicious_flow_count=int(final_state.get("suspicious_flow_count", 0)),
            prediction_summary=final_state.get("prediction_summary", {}),
            correlated_entities=final_state.get("correlated_entities", []),
            confidence_assessment=final_state.get("confidence_assessment", {}),
            timeline=final_state.get("timeline", []),
            epistemic_sections=final_state.get("epistemic_sections", {}),
            consolidated_summary=str(final_state.get("consolidated_summary", "")),
            llm_used=bool(final_state.get("llm_used", False)),
            llm_model=final_state.get("llm_model"),
            warnings=final_state.get("warnings", []),
            error_message=final_state.get("error_message"),
            started_at=started_dt.isoformat(timespec="seconds"),
            completed_at=completed_dt.isoformat(timespec="seconds"),
            duration_sec=duration,
        )

    def _compile_graph(
        self,
        *,
        request: InvestigationRequest,
        progress_callback: ProgressCallback | None,
        cancel_event: Event | None,
        partial_state_sink: dict[str, Any] | None = None,
    ):
        builder = StateGraph(InvestigationState)

        def _sync_sink(state: InvestigationState, patch: dict[str, Any]) -> dict[str, Any]:
            if partial_state_sink is not None:
                merged = {**state, **patch}
                partial_state_sink.clear()
                partial_state_sink.update(merged)
            return patch

        def _supervisor(state: InvestigationState) -> dict[str, Any]:
            return _sync_sink(
                state,
                self._supervisor_node(
                    state,
                    request=request,
                    progress_callback=progress_callback,
                    cancel_event=cancel_event,
                ),
            )

        builder.add_node("supervisor", _supervisor)

        ml_inner = self._make_ml_inference_node(
            request=request,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )

        def _wrapped_ml(state: InvestigationState) -> dict[str, Any]:
            return _sync_sink(state, ml_inner(state))

        builder.add_node("ml_inference", _wrapped_ml)
        builder.add_edge("ml_inference", "supervisor")

        for aid in (
            "network_monitoring",
            "threat_detection",
            "log_analysis",
            "threat_intelligence",
            "investigation",
            "incident_response",
        ):
            inner_node = self._make_agent_node(
                aid,
                request=request,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )

            def _wrapped_node(state: InvestigationState, fn=inner_node) -> dict[str, Any]:
                return _sync_sink(state, fn(state))

            builder.add_node(aid, _wrapped_node)
            builder.add_edge(aid, "supervisor")

        builder.add_node("finalize", self._finalize_node)
        builder.add_edge(START, "supervisor")
        builder.add_conditional_edges(
            "supervisor",
            lambda st: str(st.get("next_node", "finalize")),
            {
                "ml_inference": "ml_inference",
                "network_monitoring": "network_monitoring",
                "threat_detection": "threat_detection",
                "log_analysis": "log_analysis",
                "threat_intelligence": "threat_intelligence",
                "investigation": "investigation",
                "incident_response": "incident_response",
                "finalize": "finalize",
            },
        )
        builder.add_edge("finalize", END)
        return builder.compile()

    @staticmethod
    def _allowed_agents(request: InvestigationRequest) -> tuple[str, ...]:
        if request.request_type == "custom":
            if request.selected_agents:
                return tuple(dict.fromkeys(request.selected_agents))
            return _PRESETS["full_investigation"]
        return _PRESETS.get(request.request_type, _PRESETS["full_investigation"])

    def _supervisor_node(
        self,
        state: InvestigationState,
        *,
        request: InvestigationRequest,
        progress_callback: ProgressCallback | None,
        cancel_event: Event | None,
    ) -> dict[str, Any]:
        decisions = list(state.get("supervisor_decisions", []))
        executed = list(state.get("executed_agents", []))
        skipped = list(state.get("skipped_agents", []))
        missing = list(state.get("missing_evidence", []))
        warnings = list(state.get("warnings", []))
        step_count = int(state.get("step_count", 0))
        max_steps = int(state.get("max_steps", request.max_steps))
        ctx = dict(state.get("available_context", {}))

        # 1. Governance checks: cancellation, timeout, max steps
        if cancel_event is not None and cancel_event.is_set():
            decisions.append(
                {
                    "step": step_count,
                    "chosen_node": "finalize",
                    "rationale": "Cancellation requested; halting routing cleanly.",
                    "available_signals": ctx,
                }
            )
            return {
                "next_node": "finalize",
                "status": "cancelled",
                "error_message": "Investigation cancelled by analyst.",
                "supervisor_decisions": decisions,
            }

        elapsed = time.perf_counter() - float(state.get("started_monotonic", time.perf_counter()))
        if elapsed > float(state.get("timeout_sec", request.timeout_sec)):
            msg = f"Investigation timed out after {elapsed:.2f}s (limit: {request.timeout_sec}s)."
            decisions.append(
                {
                    "step": step_count,
                    "chosen_node": "finalize",
                    "rationale": msg,
                    "available_signals": ctx,
                }
            )
            return {
                "next_node": "finalize",
                "status": "timed_out",
                "error_message": msg,
                "supervisor_decisions": decisions,
            }

        if step_count >= max_steps:
            msg = (
                f"Reached maximum orchestration step limit ({max_steps}); "
                "halting further agent routing to prevent loops."
            )
            warnings.append(msg)
            decisions.append(
                {
                    "step": step_count,
                    "chosen_node": "finalize",
                    "rationale": msg,
                    "available_signals": ctx,
                }
            )
            return {
                "next_node": "finalize",
                "status": "completed",
                "warnings": warnings,
                "supervisor_decisions": decisions,
            }

        allowed = self._allowed_agents(request)

        def _note_skip(agent_id: str, reason: str) -> None:
            if agent_id not in skipped:
                skipped.append(agent_id)
                missing.append(reason)

        # 2. Collection agents routing following allowed order (skip missing inputs)
        next_node: str | None = None
        rationale = ""
        followup_inds: list[str] = list(state.get("followup_indicators", []))
        second_pass_requested = bool(state.get("second_pass_requested", False))

        for candidate in allowed:
            if candidate in ("investigation", "incident_response"):
                continue
            if candidate in executed or candidate in skipped:
                continue

            if candidate == "ml_inference":
                has_ml = int(ctx.get("validated_models_count", 0)) > 0
                has_flows = int(ctx.get("flows_count", 0)) > 0
                if (
                    (has_ml and has_flows)
                    or request.request_type == "ml_threat_audit"
                    or request.model_id is not None
                ):
                    next_node = "ml_inference"
                    rationale = (
                        "Routing to ML Inference pipeline "
                        f"(model_id={request.model_id or 'auto'}, "
                        f"{ctx.get('flows_count', 0)} persisted flow(s))."
                    )
                    break
                _note_skip(
                    "ml_inference",
                    "ML Inference skipped: requires >=1 validated ML model and >=1 persisted flow.",
                )

            elif candidate == "network_monitoring":
                if int(ctx.get("flows_count", 0)) > 0 or request.request_type == "network_triage":
                    next_node = "network_monitoring"
                    rationale = (
                        "Routing to Network Monitoring Agent "
                        f"({ctx.get('flows_count', 0)} persisted flow(s))."
                    )
                    break
                _note_skip(
                    "network_monitoring",
                    "Network Monitoring skipped: 0 PCAP flows imported in SQLite.",
                )

            elif candidate == "threat_detection":
                has_ml = int(ctx.get("validated_models_count", 0)) > 0
                has_flows = int(ctx.get("flows_count", 0)) > 0
                if (
                    (has_ml and has_flows)
                    or request.request_type == "ml_threat_audit"
                    or request.model_id is not None
                ):
                    next_node = "threat_detection"
                    rationale = (
                        "Routing to Threat Detection Agent "
                        f"({ctx.get('validated_models_count', 0)} model(s), "
                        f"{ctx.get('flows_count', 0)} flow(s))."
                    )
                    break
                _note_skip(
                    "threat_detection",
                    "Threat Detection skipped: requires >=1 validated ML model and >=1 flow.",
                )

            elif candidate == "log_analysis":
                if (
                    bool(ctx.get("log_exists"))
                    or int(ctx.get("db_events_count", 0)) > 0
                    or request.request_type == "log_audit"
                ):
                    next_node = "log_analysis"
                    rationale = (
                        "Routing to Log Analysis Agent to audit structured logs and SQLite events."
                    )
                    break
                _note_skip("log_analysis", "Log Analysis skipped: no logs or DB events available.")

            elif candidate == "threat_intelligence":
                discovered = state.get("discovered_indicators", [])
                if (
                    discovered
                    or int(ctx.get("flows_count", 0)) > 0
                    or request.request_type == "ioc_enrichment"
                ):
                    next_node = "threat_intelligence"
                    rationale = (
                        f"Routing to Threat Intelligence Agent ({len(discovered)} indicator(s), "
                        f"{ctx.get('local_ti_feed_count', 0)} local IOC(s))."
                    )
                    break
                _note_skip(
                    "threat_intelligence",
                    "Threat Intelligence skipped: no explicit or flow indicators available.",
                )

        # 3. Missing-evidence follow-up check (bounded single second pass for newly uncovered IPs)
        if (
            next_node is None
            and request.allow_second_pass
            and not second_pass_requested
            and "threat_intelligence" in allowed
            and step_count + 2 < max_steps
        ):
            checked = set(state.get("checked_indicators", []))
            discovered_all = list(dict.fromkeys(state.get("discovered_indicators", [])))
            unseen = [ind for ind in discovered_all if ind not in checked]
            if unseen and "threat_intelligence" in executed:
                next_node = "threat_intelligence"
                followup_inds = unseen[:25]
                second_pass_requested = True
                rationale = (
                    f"Second-pass IOC enrichment requested for {len(followup_inds)} newly "
                    "discovered indicator(s) from upstream telemetry/ML findings."
                )

        # 4. Investigation correlation & Incident Response advisory stages
        if next_node is None and "investigation" in allowed and "investigation" not in executed:
            next_node = "investigation"
            rationale = (
                f"Routing to Investigation Agent to build timeline & correlate {len(executed)} "
                "completed agent stage(s)."
            )

        if (
            next_node is None
            and "incident_response" in allowed
            and "incident_response" not in executed
        ):
            next_node = "incident_response"
            rationale = (
                "Routing to Incident Response Agent for prioritized advisory recommendations."
            )

        if next_node is None:
            next_node = "finalize"
            rationale = "All applicable investigation stages completed; consolidating findings."

        decisions.append(
            {
                "step": step_count,
                "chosen_node": next_node,
                "rationale": rationale,
                "available_signals": ctx,
            }
        )
        if progress_callback:
            pct = min(92, 10 + int(80 * (step_count / max(1, max_steps))))
            progress_callback(pct, f"[Supervisor] {rationale}")

        return {
            "next_node": next_node,
            "skipped_agents": skipped,
            "missing_evidence": missing,
            "warnings": warnings,
            "followup_indicators": followup_inds,
            "second_pass_requested": second_pass_requested,
            "supervisor_decisions": decisions,
        }

    def _make_ml_inference_node(
        self,
        *,
        request: InvestigationRequest,
        progress_callback: ProgressCallback | None,
        cancel_event: Event | None,
    ):
        def _node(state: InvestigationState) -> dict[str, Any]:
            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError("Investigation cancelled before ML inference.")
            elapsed = time.perf_counter() - float(
                state.get("started_monotonic", time.perf_counter())
            )
            if elapsed > float(state.get("timeout_sec", request.timeout_sec)):
                raise InvestigationTimeoutError(
                    f"Investigation timed out after {elapsed:.2f}s (limit: {request.timeout_sec}s)."
                )
            step_num = int(state.get("step_count", 0)) + 1
            executed = list(state.get("executed_agents", []))
            if "ml_inference" not in executed:
                executed.append("ml_inference")
            sequence = list(state.get("execution_sequence", []))
            evidence_refs = list(state.get("evidence_refs", []))
            missing = list(state.get("missing_evidence", []))
            warnings = list(state.get("warnings", []))

            if progress_callback:
                pct = min(88, 12 + int(78 * (step_num / max(1, request.max_steps))))
                progress_callback(
                    pct, f"[Step {step_num}/{request.max_steps}] Running validated ML inference..."
                )

            node_t0 = time.perf_counter()
            try:
                model, validation = self._ml_service.select_validated_model(request.model_id)
                if model is None or validation is None:
                    raise MLError("No trained ML models are registered locally.")

                inf_summary = self._ml_service.evaluate_network_flows(
                    model.id,
                    capture_id=request.capture_id,
                    flow_limit=request.flow_limit,
                    force_re_evaluate=request.force_ml_re_evaluate,
                    cancel_event=cancel_event,
                )
                dur = round(max(0.0, time.perf_counter() - node_t0), 4)
                selected_model = {
                    "model_id": model.id,
                    "experiment_id": model.experiment_id,
                    "model_name": model.model_name,
                    "model_version": model.model_version,
                    "model_type": model.model_type,
                    "algorithm": model.algorithm,
                    "schema_version": validation["schema_version"],
                    "validation_status": validation["validation_status"],
                    "sha256_verified": True,
                    "decision_threshold": inf_summary.get("decision_threshold"),
                }
                ev_id = f"ev_ml_batch_{inf_summary.get('evaluation_uid', model.id)}"
                evidence_refs.append(
                    {
                        "originating_agent": "ml_inference",
                        "agent_name": "Validated ML Inference Pipeline",
                        "step": step_num,
                        "evidence_id": ev_id,
                        "source_type": "ml_inference_batch",
                        "source_id": str(model.id),
                        "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
                        "summary": (
                            f"Model {model.model_name} {model.model_version} (SHA-256 verified, "
                            f"schema={validation['schema_version']}) evaluated "
                            f"{inf_summary['evaluated_count']} flow(s) "
                            f"(new={inf_summary['newly_evaluated_count']}, "
                            f"reused={inf_summary['reused_count']}, "
                            f"suspicious={inf_summary['suspicious_count']})."
                        ),
                        "details": inf_summary,
                    }
                )
                sequence.append(
                    {
                        "step": step_num,
                        "node": "ml_inference",
                        "agent_id": "ml_inference",
                        "status": "completed",
                        "duration_sec": dur,
                        "findings_count": 0,
                        "evidence_count": 1,
                        "summary": (
                            f"ML evaluated {inf_summary['evaluated_count']} flow(s) "
                            f"({inf_summary['suspicious_count']} suspicious) via "
                            f"{model.model_name} {model.model_version}."
                        ),
                        "error_message": None,
                    }
                )
                return {
                    "step_count": step_num,
                    "executed_agents": executed,
                    "execution_sequence": sequence,
                    "evidence_refs": evidence_refs,
                    "ml_completed": True,
                    "selected_model": selected_model,
                    "evaluated_flow_count": int(inf_summary.get("evaluated_count", 0)),
                    "suspicious_flow_count": int(inf_summary.get("suspicious_count", 0)),
                    "prediction_summary": inf_summary,
                }
            except WorkerCancelledError:
                raise
            except (MLError, ModelCompatibilityError) as exc:
                dur = round(max(0.0, time.perf_counter() - node_t0), 4)
                err_text = redact_sensitive_text(str(exc))
                missing.append(f"ml_inference failed cleanly: {err_text}")
                warnings.append(f"[ml_inference] Non-fatal ML stage failure: {err_text}")
                sequence.append(
                    {
                        "step": step_num,
                        "node": "ml_inference",
                        "agent_id": "ml_inference",
                        "status": "failed",
                        "duration_sec": dur,
                        "findings_count": 0,
                        "evidence_count": 0,
                        "summary": "ML inference failed integrity/prerequisite validation cleanly.",
                        "error_message": err_text,
                    }
                )
                return {
                    "step_count": step_num,
                    "executed_agents": executed,
                    "execution_sequence": sequence,
                    "missing_evidence": missing,
                    "warnings": warnings,
                    "ml_completed": False,
                }

        return _node

    def _make_agent_node(
        self,
        agent_id: str,
        *,
        request: InvestigationRequest,
        progress_callback: ProgressCallback | None,
        cancel_event: Event | None,
    ):
        def _node(state: InvestigationState) -> dict[str, Any]:
            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError(f"Investigation cancelled before {agent_id}.")
            elapsed = time.perf_counter() - float(
                state.get("started_monotonic", time.perf_counter())
            )
            if elapsed > float(state.get("timeout_sec", request.timeout_sec)):
                raise InvestigationTimeoutError(
                    f"Investigation timed out after {elapsed:.2f}s (limit: {request.timeout_sec}s)."
                )
            step_num = int(state.get("step_count", 0)) + 1
            executed = list(state.get("executed_agents", []))
            if agent_id not in executed:
                executed.append(agent_id)
            sequence = list(state.get("execution_sequence", []))
            agent_results = dict(state.get("agent_results", {}))
            raw_findings = list(state.get("raw_findings", []))
            evidence_refs = list(state.get("evidence_refs", []))
            correlated_findings = list(state.get("correlated_findings", []))
            recommendations = list(state.get("recommendations", []))
            missing = list(state.get("missing_evidence", []))
            warnings = list(state.get("warnings", []))
            checked = list(state.get("checked_indicators", []))
            discovered = list(state.get("discovered_indicators", []))

            params = dict(request.agent_parameters.get(agent_id, {}))
            blackboard: dict[str, Any] = copy.deepcopy(state.get("shared_blackboard") or {})
            blackboard["discovered_indicators"] = list(dict.fromkeys(discovered))[:40]
            blackboard["missing_evidence"] = list(missing)
            if state.get("prediction_summary"):
                blackboard["ml_inference_summary"] = copy.deepcopy(state["prediction_summary"])
            context_data: dict[str, Any] = {"shared_blackboard": blackboard}

            if agent_id == "network_monitoring" and request.capture_id is not None:
                params.setdefault("capture_id", request.capture_id)
            elif agent_id == "threat_detection":
                sel_mid = request.model_id or (state.get("selected_model") or {}).get("model_id")
                if sel_mid is not None:
                    params.setdefault("model_id", int(sel_mid))
                if request.capture_id is not None:
                    params.setdefault("capture_id", request.capture_id)
                params.setdefault("flow_limit", request.flow_limit)
                params.setdefault("force_re_evaluate", False)
                if state.get("prediction_summary"):
                    context_data["ml_inference_summary"] = state["prediction_summary"]
            elif agent_id == "threat_intelligence":
                is_pass2 = bool(state.get("followup_indicators"))
                target_inds = state.get("followup_indicators") or discovered
                if target_inds:
                    params.setdefault("indicators", list(dict.fromkeys(target_inds)))
                if is_pass2 or target_inds:
                    params.setdefault("include_flow_endpoints", False)
                for ind in params.get("indicators", []):
                    if ind not in checked:
                        checked.append(ind)
            elif agent_id == "investigation":
                if request.focus_indicator:
                    params.setdefault("focus_indicator", request.focus_indicator)
                context_data["agent_results"] = list(agent_results.values())
                if self._correlation_service is not None:
                    try:
                        inv_uid = state.get("investigation_uid", "")
                        corr_out = self._correlation_service.run_correlation(
                            title=f"Investigation Auto-Correlation ({inv_uid})",
                            flow_limit=min(request.flow_limit, 400),
                            cancel_event=cancel_event,
                        )
                        blackboard["correlation_clusters"] = corr_out.get("clusters", [])
                        blackboard["correlation_summary"] = corr_out.get("summary", "")
                    except WorkerCancelledError:
                        raise
                    except Exception as exc:
                        warnings.append(f"[correlation] Non-fatal correlation fallback: {exc}")
            elif agent_id == "incident_response":
                combined_inputs = list(correlated_findings) or list(raw_findings)
                context_data["findings"] = combined_inputs

            agent_input = AgentInput(
                agent_id=agent_id,
                parameters=params,
                use_llm=request.use_llm,
                llm_model=request.llm_model,
                context_data=context_data,
            )

            if progress_callback:
                pct = min(90, 12 + int(78 * (step_num / max(1, request.max_steps))))
                progress_callback(
                    pct, f"[Step {step_num}/{request.max_steps}] Running {agent_id}..."
                )

            node_t0 = time.perf_counter()
            agent = self._agent_service.get_agent(agent_id)
            try:
                res = agent.run(agent_input, cancel_event=cancel_event)
                res_dict = res.model_dump()
                key_name = (
                    f"{agent_id}_pass2"
                    if agent_id in agent_results and state.get("second_pass_requested")
                    else agent_id
                )
                agent_results[key_name] = res_dict

                for ev in res.evidence:
                    ev_entry = {
                        "originating_agent": agent_id,
                        "agent_name": res.agent_name,
                        "step": step_num,
                        **ev.model_dump(),
                    }
                    evidence_refs.append(ev_entry)
                    # Extract IPs/indicators discovered in evidence for potential IOC follow-up
                    details = ev.details or {}
                    for ip_key in ("src_ip", "dst_ip", "entity_ip", "indicator"):
                        val = details.get(ip_key)
                        if val and str(val) not in discovered:
                            discovered.append(str(val))

                for f_obj in res.findings:
                    f_dict = {
                        "originating_agent": agent_id,
                        "agent_name": res.agent_name,
                        "step": step_num,
                        **f_obj.model_dump(),
                    }
                    if agent_id == "investigation":
                        correlated_findings.append(f_dict)
                    elif agent_id == "incident_response":
                        recommendations.append(f_dict)
                    else:
                        raw_findings.append(f_dict)

                    meta = f_obj.metadata or {}
                    if meta.get("entity_ip") and str(meta["entity_ip"]) not in discovered:
                        discovered.append(str(meta["entity_ip"]))

                warnings.extend(w for w in res.warnings if w not in warnings)
                sequence.append(
                    {
                        "step": step_num,
                        "node": agent_id,
                        "agent_id": agent_id,
                        "status": res.status,
                        "duration_sec": res.duration_sec,
                        "findings_count": len(res.findings),
                        "evidence_count": len(res.evidence),
                        "summary": redact_sensitive_text(res.summary),
                        "error_message": None,
                    }
                )
                llm_used = bool(state.get("llm_used", False) or res.llm_used)
                llm_model = res.llm_model or state.get("llm_model")
                patch: dict[str, Any] = {
                    "step_count": step_num,
                    "executed_agents": executed,
                    "execution_sequence": sequence,
                    "agent_results": agent_results,
                    "raw_findings": raw_findings,
                    "evidence_refs": evidence_refs,
                    "correlated_findings": correlated_findings,
                    "recommendations": recommendations,
                    "missing_evidence": missing,
                    "warnings": warnings,
                    "checked_indicators": checked,
                    "discovered_indicators": discovered,
                    "shared_blackboard": blackboard,
                    "llm_used": llm_used,
                    "llm_model": llm_model,
                }
                if agent_id == "threat_detection":
                    metrics = res.metrics or {}
                    if not state.get("selected_model") and metrics.get("model_id"):
                        patch["selected_model"] = {
                            "model_id": metrics.get("model_id"),
                            "experiment_id": metrics.get("experiment_id"),
                            "model_name": metrics.get("model_name"),
                            "model_type": metrics.get("model_type"),
                            "algorithm": metrics.get("algorithm"),
                            "schema_version": metrics.get("schema_version"),
                            "validation_status": "validated",
                            "sha256_verified": True,
                            "decision_threshold": metrics.get("decision_threshold"),
                        }
                    if not state.get("prediction_summary"):
                        patch["evaluated_flow_count"] = int(metrics.get("flows_evaluated", 0))
                        patch["suspicious_flow_count"] = int(metrics.get("suspicious_flagged", 0))
                        patch["prediction_summary"] = {
                            "model_id": metrics.get("model_id"),
                            "experiment_id": metrics.get("experiment_id"),
                            "model_name": metrics.get("model_name"),
                            "model_type": metrics.get("model_type"),
                            "algorithm": metrics.get("algorithm"),
                            "score_type": metrics.get("score_type"),
                            "decision_threshold": metrics.get("decision_threshold"),
                            "evaluated_count": int(metrics.get("flows_evaluated", 0)),
                            "suspicious_count": int(metrics.get("suspicious_flagged", 0)),
                            "uncertain_count": int(metrics.get("uncertain_flagged", 0)),
                            "class_counts": metrics.get("class_counts", {}),
                            "top_feature_importances": metrics.get(
                                "top_feature_importances", []
                            ),
                        }
                elif agent_id == "investigation":
                    inv_metrics = res.metrics or {}
                    if inv_metrics.get("correlated_entities"):
                        patch["correlated_entities"] = inv_metrics["correlated_entities"]
                    if inv_metrics.get("timeline"):
                        patch["timeline"] = inv_metrics["timeline"]
                return patch
            except WorkerCancelledError:
                raise
            except AgentError as exc:
                dur = round(max(0.0, time.perf_counter() - node_t0), 4)
                err_text = redact_sensitive_text(str(exc))
                missing.append(f"{agent_id} failed cleanly: {err_text}")
                warnings.append(f"[{agent_id}] Non-fatal agent failure: {err_text}")
                sequence.append(
                    {
                        "step": step_num,
                        "node": agent_id,
                        "agent_id": agent_id,
                        "status": "failed",
                        "duration_sec": dur,
                        "findings_count": 0,
                        "evidence_count": 0,
                        "summary": f"{agent.metadata.name} failed without halting graph.",
                        "error_message": err_text,
                    }
                )
                return {
                    "step_count": step_num,
                    "executed_agents": executed,
                    "execution_sequence": sequence,
                    "missing_evidence": missing,
                    "warnings": warnings,
                }

        return _node

    @staticmethod
    def build_epistemic_and_confidence(
        state: Mapping[str, Any] | InvestigationState,
    ) -> dict[str, Any]:
        """Partition investigation artifacts into epistemic tiers & reconcile ML/agent counts."""
        raw_findings = list(state.get("raw_findings", []))
        corr_findings = list(state.get("correlated_findings", []))
        recs = list(state.get("recommendations", []))
        ev_refs = list(state.get("evidence_refs", []))
        ctx = dict(state.get("available_context", {}))
        sel_model = dict(state.get("selected_model") or {})
        pred_summary = dict(state.get("prediction_summary") or {})
        evaluated_cnt = int(
            state.get("evaluated_flow_count", pred_summary.get("evaluated_count", 0))
        )
        suspicious_cnt = int(
            state.get("suspicious_flow_count", pred_summary.get("suspicious_count", 0))
        )

        # Preserve both correlated findings AND upstream agent findings cleanly
        consolidated = [*corr_findings, *raw_findings]

        # Separate epistemic categories clearly so predictions are never mislabelled as incidents
        ml_predictions: list[dict[str, Any]] = [
            f
            for f in consolidated
            if f.get("category")
            in {"ml_threat_prediction", "anomaly_score_outlier", "ml_attribute_cluster"}
        ]
        per_flow_ml_cnt = sum(
            1
            for f in ml_predictions
            if f.get("category") in {"ml_threat_prediction", "anomaly_score_outlier"}
        )
        cluster_ml_cnt = sum(
            1 for f in ml_predictions if f.get("category") == "ml_attribute_cluster"
        )
        ti_matches: list[dict[str, Any]] = [
            f
            for f in consolidated
            if f.get("originating_agent") == "threat_intelligence"
            or "threat_intel" in str(f.get("category", "")).lower()
        ]
        agent_interpretations: list[dict[str, Any]] = [
            f
            for f in consolidated
            if f not in ml_predictions and f not in ti_matches
        ]
        verified_facts: list[dict[str, Any]] = [
            {
                "fact_id": "ctx_telemetry",
                "summary": (
                    f"SQLite stores {ctx.get('flows_count', 0)} persisted flow(s) across "
                    f"{ctx.get('captures_count', 0)} capture(s) and "
                    f"{ctx.get('validated_models_count', 0)} validated model(s)."
                ),
                "source": "sqlite_inventory",
            }
        ]
        if sel_model:
            verified_facts.append(
                {
                    "fact_id": "model_sha256",
                    "summary": (
                        f"Model {sel_model.get('model_name')} "
                        f"{sel_model.get('model_version', '')} "
                        "passed SHA-256 checksum & "
                        f"{sel_model.get('schema_version', 'aegis.flow.v1')} verification."
                    ).strip(),
                    "source": "model_registry",
                }
            )
        # Only factual log/flow/checksum/matched-local-TI evidence may enter verified_facts;
        # predictions ("flow_prediction"), unverified external TI, and syntheses stay out.
        for ev in ev_refs:
            stype = str(ev.get("source_type", ""))
            if stype in {
                "ml_inference_batch",
                "network_flow",
                "network_flow_group",
                "system_log_group",
                "system_log_line",
                "log_temporal_cluster",
                "security_log_entry",
                "local_threat_intel",
            }:
                verified_facts.append(
                    {
                        "fact_id": ev.get("evidence_id"),
                        "summary": ev.get("summary", ""),
                        "source": stype,
                        "timestamp": ev.get("timestamp"),
                    }
                )

        epistemic_sections = {
            "ml_predictions": ml_predictions,
            "agent_interpretations": agent_interpretations,
            "threat_intelligence_matches": ti_matches,
            "verified_facts": verified_facts[:50],
            "analyst_recommendations": recs,
        }

        td_res = (state.get("agent_results") or {}).get("threat_detection") or {}
        td_metrics = td_res.get("metrics") if isinstance(td_res, dict) else {}
        filtered_below_conf = int((td_metrics or {}).get("filtered_below_min_confidence", 0))
        if td_metrics and int(td_metrics.get("flows_evaluated", 0)) > 0 and evaluated_cnt == 0:
            evaluated_cnt = int(td_metrics["flows_evaluated"])
            suspicious_cnt = int(td_metrics.get("suspicious_flagged", 0)) + filtered_below_conf

        if pred_summary:
            pred_summary["per_flow_suspicious_findings"] = per_flow_ml_cnt
            pred_summary["ml_cluster_findings"] = cluster_ml_cnt
            pred_summary["filtered_below_min_confidence"] = filtered_below_conf

        uncertain_notes: list[str] = []
        if sel_model.get("model_type") == "anomaly_detection":
            uncertain_notes.append(
                "IsolationForest produces uncalibrated anomaly scores (NOT threat probabilities)."
            )
        if td_metrics and int(td_metrics.get("uncertain_flagged", 0)) > 0:
            uncertain_notes.append(
                f"{td_metrics['uncertain_flagged']} flagged prediction(s) lie near the "
                "decision threshold or lack calibrated probabilities."
            )
        if filtered_below_conf > 0:
            uncertain_notes.append(
                f"{filtered_below_conf} non-benign prediction(s) fell below "
                "min_confidence threshold."
            )
        uncertain_notes.append(
            "Phase 3.5 cross-capture domain caveat: supervised ML predictions do not "
            "guarantee zero-day generalization without log or threat-intelligence corroboration."
        )

        inv_res = (state.get("agent_results") or {}).get("investigation") or {}
        inv_metrics = inv_res.get("metrics") if isinstance(inv_res, dict) else {}
        contradictions = list((inv_metrics or {}).get("contradictions") or [])
        info_gaps = list((inv_metrics or {}).get("missing_information") or [])

        confidence_assessment = {
            "ml_evaluated_flows": evaluated_cnt,
            "ml_suspicious_flows": suspicious_cnt,
            "ml_per_flow_findings": per_flow_ml_cnt,
            "ml_cluster_findings": cluster_ml_cnt,
            "ml_filtered_below_confidence": filtered_below_conf,
            "verified_facts_count": len(epistemic_sections["verified_facts"]),
            "ti_confirmed_hits": sum(
                1
                for item in ti_matches
                if item.get("category") == "verified_threat_intel_hit"
            ),
            "corroborated_entities_count": len(state.get("correlated_entities", [])),
            "contradictions_count": len(contradictions),
            "contradictions": contradictions,
            "missing_information": info_gaps,
            "uncertainty_notes": uncertain_notes,
            "verified_vs_predicted_boundary": (
                "ML predictions remain probabilistic/outlier indicators until corroborated by "
                "telemetry, logs, or threat-intelligence facts."
            ),
        }

        timeline = list(state.get("timeline") or [])
        if not timeline and ev_refs:
            timeline = [
                {
                    "timestamp": str(ev.get("timestamp") or "unknown_timestamp"),
                    "agent_id": ev.get("originating_agent"),
                    "evidence_ref": ev.get("evidence_id"),
                    "source_type": ev.get("source_type"),
                    "summary": ev.get("summary", ""),
                }
                for ev in ev_refs[:30]
            ]

        return {
            "evaluated_flow_count": evaluated_cnt,
            "suspicious_flow_count": suspicious_cnt,
            "prediction_summary": pred_summary,
            "epistemic_sections": epistemic_sections,
            "confidence_assessment": confidence_assessment,
            "timeline": timeline,
            "consolidated_findings": consolidated,
        }

    @classmethod
    def _finalize_node(cls, state: InvestigationState) -> dict[str, Any]:
        status = str(state.get("status", "running"))
        if status == "running":
            status = "completed"

        executed = state.get("executed_agents", [])
        skipped = state.get("skipped_agents", [])
        raw_findings = state.get("raw_findings", [])
        corr_findings = state.get("correlated_findings", [])
        recs = state.get("recommendations", [])
        ev_refs = state.get("evidence_refs", [])
        missing = state.get("missing_evidence", [])
        sel_model = state.get("selected_model") or {}

        built = cls.build_epistemic_and_confidence(state)
        evaluated_cnt = built["evaluated_flow_count"]
        suspicious_cnt = built["suspicious_flow_count"]

        if status in {"cancelled", "timed_out"}:
            summary = (
                f"Investigation halted early ({status}): {state.get('error_message', '')} "
                f"Completed {len(executed)} stage(s) before termination."
            )
        else:
            ml_note = (
                f"ML evaluated {evaluated_cnt} flow(s) ({suspicious_cnt} suspicious) via "
                f"{sel_model.get('model_name')} {sel_model.get('model_version', '')}. "
                if sel_model
                else "No ML model applied in this run. "
            )
            summary = (
                f"Coordinated LangGraph investigation completed {len(executed)} stage(s) "
                f"(skipped {len(skipped)} due to missing/unselected prerequisites). "
                + ml_note
                + f"Collected {len(ev_refs)} traceable evidence item(s), "
                f"{len(raw_findings)} agent/ML finding(s), "
                f"{len(corr_findings)} correlation finding(s), "
                f"and {len(recs)} advisory recommendation(s)."
            )
            if missing:
                summary += f" Missing/unavailable gaps recorded: {len(missing)}."

        return {
            "status": status,
            "evaluated_flow_count": evaluated_cnt,
            "suspicious_flow_count": suspicious_cnt,
            "prediction_summary": built["prediction_summary"],
            "epistemic_sections": built["epistemic_sections"],
            "confidence_assessment": built["confidence_assessment"],
            "timeline": built["timeline"],
            "correlated_findings": built["consolidated_findings"],
            "consolidated_summary": summary,
        }
