"""Agent 5: Investigation Agent combining upstream agent results into a traceable timeline."""

from __future__ import annotations

import json
from collections import defaultdict
from threading import Event
from typing import Any

from app.agents.base import AgentDraftOutput, BaseSecurityAgent, ProgressCallback
from app.agents.llm_client import OllamaClient
from app.agents.schemas import AgentFinding, AgentInput, AgentMetadata, EvidenceItem
from app.config.logging_config import get_logger
from app.database.database import DatabaseManager

logger = get_logger("agents.investigation")


class InvestigationAgent(BaseSecurityAgent):
    """Correlates findings across completed agent outputs and constructs an incident timeline."""

    UPSTREAM_AGENT_IDS = (
        "network_monitoring",
        "threat_detection",
        "log_analysis",
        "threat_intelligence",
    )

    def __init__(
        self,
        *,
        database: DatabaseManager,
        llm_client: OllamaClient | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client)
        self._database = database

    @property
    def metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id="investigation",
            name="Investigation Agent",
            role="Cross-Signal Evidence & Timeline Correlator",
            description=(
                "Combines persisted findings from Network Monitoring, Threat Detection, Log "
                "Analysis, and Threat Intelligence (or context payloads) into a chronological, "
                "traceable incident timeline without autonomous multi-agent orchestration."
            ),
            data_sources=("agent_runs", "explicit_context_findings"),
            default_parameters={
                "lookback_runs_per_agent": 1,
                "focus_indicator": "",
            },
        )

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:
        self._parse_int_param(parameters, "lookback_runs_per_agent", 1, min_val=1, max_val=20)

    def _load_upstream_payloads(self, agent_input: AgentInput) -> list[dict[str, Any]]:
        """Load supplied context_data results or latest completed DB agent_runs."""
        supplied = agent_input.context_data.get("agent_results")
        if isinstance(supplied, list) and supplied:
            normalized: list[dict[str, Any]] = []
            for idx, item in enumerate(supplied, start=1):
                if isinstance(item, dict):
                    normalized.append(
                        {
                            "run_ref": item.get("run_id") or f"ctx_{idx}",
                            "agent_id": str(item.get("agent_id", "unknown")),
                            "agent_name": str(
                                item.get("agent_name", item.get("agent_id", "Agent"))
                            ),
                            "timestamp": str(
                                item.get("completed_at") or item.get("started_at") or ""
                            ),
                            "findings": item.get("findings") or [],
                            "evidence": item.get("evidence") or [],
                        }
                    )
            return normalized

        lookback = int(agent_input.parameters.get("lookback_runs_per_agent", 1))
        collected: list[dict[str, Any]] = []
        for aid in self.UPSTREAM_AGENT_IDS:
            rows = self._database.list_agent_runs(agent_id=aid, limit=10)
            completed = [r for r in rows if r.status == "completed"][:lookback]
            for row in completed:
                try:
                    findings = json.loads(row.findings_json or "[]")
                    evidences = json.loads(row.evidence_json or "[]")
                except json.JSONDecodeError as exc:
                    logger.warning(
                        "Skipping corrupt JSON payload on upstream agent_run#%s: %s",
                        row.id,
                        exc,
                    )
                    findings, evidences = [], []
                collected.append(
                    {
                        "run_ref": f"agent_run#{row.id}",
                        "agent_id": row.agent_id,
                        "agent_name": row.agent_name,
                        "timestamp": row.completed_at.isoformat() if row.completed_at else "",
                        "findings": findings if isinstance(findings, list) else [],
                        "evidence": evidences if isinstance(evidences, list) else [],
                    }
                )
        return collected

    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        focus = str(agent_input.parameters.get("focus_indicator", "")).strip()
        if progress_callback:
            progress_callback(25, "[Investigation] Gathering upstream agent findings & evidence...")

        sources = self._load_upstream_payloads(agent_input)
        self._check_cancelled(cancel_event)

        if not sources:
            return AgentDraftOutput(
                summary=(
                    "No completed upstream agent runs or supplied context findings exist yet. "
                    "Execute Network Monitoring, Threat Detection, Log Analysis, or Threat "
                    "Intelligence first so Investigation Agent can correlate real evidence."
                ),
                findings=[],
                evidence=[],
                reasoning_steps=["Checked SQLite agent_runs & context_data: 0 upstream findings."],
                metrics={"sources_correlated": 0, "timeline_events": 0},
                warnings=["No upstream agent evidence available; no synthetic timeline generated."],
            )

        if progress_callback:
            progress_callback(55, "[Investigation] Linking entities and ordering timeline...")

        timeline: list[dict[str, Any]] = []
        entity_sources: dict[str, set[str]] = defaultdict(set)
        entity_ev_refs: dict[str, list[str]] = defaultdict(list)
        evidence: list[EvidenceItem] = []

        for src in sources:
            self._check_cancelled(cancel_event)
            agent_id = src["agent_id"]
            run_ref = str(src["run_ref"])
            ev_lookup = {
                str(ev.get("evidence_id")): ev
                for ev in src["evidence"]
                if isinstance(ev, dict) and ev.get("evidence_id")
            }

            for ev_id, ev_obj in ev_lookup.items():
                trace_id = f"{run_ref}:{ev_id}"
                details = ev_obj.get("details") if isinstance(ev_obj.get("details"), dict) else {}
                ts = ev_obj.get("timestamp") or src["timestamp"] or "unknown_timestamp"
                summary_text = str(ev_obj.get("summary", ""))

                # Filter by focus indicator if supplied
                if (
                    focus
                    and focus.lower() not in summary_text.lower()
                    and focus.lower() not in json.dumps(details, default=str).lower()
                ):
                    continue

                timeline.append(
                    {
                        "timestamp": str(ts),
                        "agent_id": agent_id,
                        "run_ref": run_ref,
                        "evidence_ref": trace_id,
                        "source_type": ev_obj.get("source_type"),
                        "summary": summary_text,
                    }
                )
                evidence.append(
                    EvidenceItem(
                        evidence_id=trace_id,
                        source_type=f"upstream:{agent_id}",
                        source_id=str(ev_obj.get("source_id", ev_id)),
                        timestamp=str(ts) if ts != "unknown_timestamp" else None,
                        summary=f"[{run_ref}] {summary_text[:300]}",
                        details={"upstream_run": run_ref, "upstream_evidence_id": ev_id, **details},
                    )
                )

                for key in ("src_ip", "dst_ip", "indicator", "entity_ip", "module"):
                    val = details.get(key)
                    if val:
                        entity_sources[str(val)].add(agent_id)
                        entity_ev_refs[str(val)].append(trace_id)
                if details.get("flow_id") is not None:
                    flow_token = f"flow#{details['flow_id']}"
                    entity_sources[flow_token].add(agent_id)
                    entity_ev_refs[flow_token].append(trace_id)

            for finding in src["findings"]:
                if not isinstance(finding, dict):
                    continue
                meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
                refs = [f"{run_ref}:{r}" for r in finding.get("evidence_refs", [])]
                for ip_key in ("entity_ip", "src_ip", "dst_ip"):
                    if meta.get(ip_key):
                        ent = str(meta[ip_key])
                        if not focus or focus.lower() in ent.lower():
                            entity_sources[ent].add(agent_id)
                            entity_ev_refs[ent].extend(refs)
                if meta.get("flow_id") is not None:
                    ent = f"flow#{meta['flow_id']}"
                    if not focus or focus.lower() in ent.lower():
                        entity_sources[ent].add(agent_id)
                        entity_ev_refs[ent].extend(refs)

        timeline.sort(key=lambda entry: entry["timestamp"])

        findings: list[AgentFinding] = []
        # Identify multi-agent corroborated entities
        for entity, agent_set in sorted(
            entity_sources.items(), key=lambda kv: len(kv[1]), reverse=True
        ):
            if len(agent_set) >= 2:
                unique_refs = list(dict.fromkeys(entity_ev_refs[entity]))[:10]
                findings.append(
                    AgentFinding(
                        finding_id=f"inv_corr_{len(findings) + 1}",
                        title=f"Cross-Agent Corroborated Entity: {entity}",
                        severity="high" if len(agent_set) >= 3 else "medium",
                        confidence=min(0.95, 0.65 + 0.1 * len(agent_set)),
                        category="cross_agent_correlation",
                        description=(
                            f"Entity '{entity}' appeared across {len(agent_set)} independent "
                            f"agents ({', '.join(sorted(agent_set))})."
                        ),
                        reasoning=(
                            f"Linked {len(unique_refs)} traceable evidence artifact(s) referencing "
                            f"'{entity}' across separate Phase 4 telemetry/ML/TI/log outputs."
                        ),
                        evidence_refs=unique_refs,
                        recommended_next_step=(
                            "Submit consolidated timeline to Incident Response Agent for "
                            "prioritized defensive recommendations."
                        ),
                        metadata={"entity": entity, "corroborating_agents": sorted(agent_set)},
                    )
                )

        # Phase 9.4: Contradiction detection, missing-information gaps, & blackboard correlation
        blackboard = agent_input.context_data.get("shared_blackboard")
        contradictions: list[dict[str, Any]] = []
        info_gaps: list[str] = []

        ml_susp_refs: list[str] = []
        ti_clean_refs: list[str] = []
        ti_hit_refs: list[str] = []
        ml_clean_detected = False
        net_anomalies_detected = False
        log_errors_detected = False

        for src in sources:
            aid = src["agent_id"]
            if aid == "threat_detection":
                for fn in src["findings"]:
                    cat = str(fn.get("category", ""))
                    refs = [f"{src['run_ref']}:{r}" for r in fn.get("evidence_refs", [])]
                    if cat in {
                        "ml_threat_prediction",
                        "anomaly_score_outlier",
                        "ml_attribute_cluster",
                    }:
                        ml_susp_refs.extend(refs)
                    elif cat == "clean_detection_summary":
                        ml_clean_detected = True
            elif aid == "threat_intelligence":
                for fn in src["findings"]:
                    cat = str(fn.get("category", ""))
                    refs = [f"{src['run_ref']}:{r}" for r in fn.get("evidence_refs", [])]
                    if "threat_intel_hit" in cat:
                        ti_hit_refs.extend(refs)
                for ev_obj in src["evidence"]:
                    if str(ev_obj.get("source_type", "")) == "threat_intel_status":
                        ti_clean_refs.append(f"{src['run_ref']}:{ev_obj.get('evidence_id', '')}")
            elif aid == "network_monitoring":
                for fn in src["findings"]:
                    if str(fn.get("severity", "info")) in {"medium", "high", "critical"}:
                        net_anomalies_detected = True
            elif aid == "log_analysis":
                for fn in src["findings"]:
                    if str(fn.get("severity", "info")) in {"medium", "high", "critical"}:
                        log_errors_detected = True

        if ml_susp_refs and ti_hit_refs == [] and ti_clean_refs:
            contradictions.append(
                {
                    "contradiction_id": "contra_ml_vs_ti_unverified",
                    "title": "ML Suspicious Flags Lack Threat Intelligence Corroboration",
                    "detail": (
                        f"ML detection flagged suspicious traffic ({len(ml_susp_refs)} ref(s)), "
                        "but offline Threat Intelligence found 0 known malicious IOC matches."
                    ),
                    "evidence_refs": list(dict.fromkeys([*ml_susp_refs[:4], *ti_clean_refs[:4]])),
                }
            )
        if ml_clean_detected and ti_hit_refs:
            contradictions.append(
                {
                    "contradiction_id": "contra_clean_ml_vs_ti_hit",
                    "title": "Clean ML Verdict Contradicts Verified Threat Intel Hit",
                    "detail": (
                        "ML classifier scored flows benign, whereas Threat Intelligence matched "
                        "known malicious IOCs on observed endpoints (possible distribution shift)."
                    ),
                    "evidence_refs": list(dict.fromkeys(ti_hit_refs[:6])),
                }
            )
        fb_summary = self._database.get_detection_feedback_summary()
        if int(fb_summary.get("false_positive", 0)) > 0 and ml_susp_refs:
            contradictions.append(
                {
                    "contradiction_id": "contra_analyst_fp_feedback",
                    "title": "Historical Analyst False-Positive Feedback Present",
                    "detail": (
                        f"Analysts recorded {fb_summary['false_positive']} FP verdict(s) "
                        "on recent detections; review model threshold and drift before escalation."
                    ),
                    "evidence_refs": list(dict.fromkeys(ml_susp_refs[:3])),
                }
            )

        if not any(s["agent_id"] == "log_analysis" for s in sources):
            info_gaps.append("Security/system log analysis output missing from this investigation.")
        if not any(s["agent_id"] == "threat_intelligence" for s in sources):
            info_gaps.append("Threat Intelligence IOC lookup missing from this investigation.")
        if ml_susp_refs and not net_anomalies_detected and not log_errors_detected:
            info_gaps.append(
                "No corroborating network heuristic or log anomaly overlapped the ML alert window."
            )

        for idx, contra in enumerate(contradictions, start=1):
            findings.append(
                AgentFinding(
                    finding_id=f"inv_contradiction_{idx}",
                    title=f"Contradictory Evidence: {contra['title']}",
                    severity="medium",
                    confidence=0.80,
                    category="contradiction_detected",
                    description=contra["detail"],
                    reasoning=(
                        "Cross-checked upstream findings for conflicting signals so uncertain "
                        "ML/TI hypotheses cannot be promoted blindly into confirmed incidents."
                    ),
                    evidence_refs=contra["evidence_refs"],
                    recommended_next_step=(
                        "Verify packet captures, logs, and analyst feedback before classification."
                    ),
                    metadata={"contradiction_id": contra["contradiction_id"]},
                )
            )

        # Incorporate cross-source correlation clusters from shared blackboard if supplied
        if isinstance(blackboard, dict) and isinstance(
            blackboard.get("correlation_clusters"), list
        ):
            for cidx, cl in enumerate(blackboard["correlation_clusters"][:8], start=1):
                if not isinstance(cl, dict):
                    continue
                findings.append(
                    AgentFinding(
                        finding_id=f"inv_corr_cluster_{cidx}",
                        title=f"Correlated Event Cluster: {cl.get('title', 'Cluster')}",
                        severity=str(cl.get("severity", "medium")),  # type: ignore[arg-type]
                        confidence=float(cl.get("correlation_confidence", 0.6)),
                        category="cross_source_correlation",
                        description=(
                            f"{cl.get('explanation', '')} "
                            f"Disclaimer: {cl.get('causal_disclaimer', '')}"
                        ).strip(),
                        reasoning=(
                            f"Deterministic correlation rule '{cl.get('rule_id', '')}' across "
                            f"{', '.join(cl.get('source_types', []))}."
                        ),
                        evidence_refs=[
                            f"{r.get('source_type')}:{r.get('source_ref')}"
                            for r in (cl.get("evidence_refs") or [])[:8]
                            if isinstance(r, dict)
                        ],
                        metadata={
                            "entity": cl.get("primary_indicator", ""),
                            "cluster_uid": cl.get("cluster_uid", ""),
                            "is_verified_incident": False,
                        },
                    )
                )

        if timeline:
            findings.append(
                AgentFinding(
                    finding_id="inv_timeline_summary",
                    title=f"Reconstructed Evidence Timeline ({len(timeline)} events)",
                    severity="medium" if any(f.severity == "high" for f in findings) else "info",
                    confidence=0.90,
                    category="incident_timeline",
                    description=(
                        f"Ordered {len(timeline)} traceable evidence record(s) from "
                        f"{timeline[0]['timestamp']} to {timeline[-1]['timestamp']}."
                    ),
                    reasoning=(
                        f"Combined {len(sources)} upstream run(s) chronologically using exact "
                        "upstream run IDs and evidence references."
                    ),
                    evidence_refs=[item["evidence_ref"] for item in timeline[:12]],
                    metadata={
                        "timeline_start": timeline[0]["timestamp"],
                        "timeline_end": timeline[-1]["timestamp"],
                    },
                )
            )

        multi_count = sum(1 for s in entity_sources.values() if len(s) >= 2)
        correlated_entities = [
            {
                "entity": entity,
                "sources": sorted(agent_set),
                "evidence_refs": list(dict.fromkeys(entity_ev_refs[entity]))[:12],
                "corroborated": len(agent_set) >= 2,
            }
            for entity, agent_set in sorted(
                entity_sources.items(), key=lambda kv: (len(kv[1]), kv[0]), reverse=True
            )[:25]
        ]
        reasoning_steps = [
            f"Ingested {len(sources)} completed upstream agent output(s).",
            f"Constructed {len(timeline)}-event timeline preserving run/evidence IDs.",
            f"Identified {multi_count} multi-agent entity correlation(s), "
            f"{len(contradictions)} contradiction(s), and {len(info_gaps)} gap(s).",
        ]

        summary = (
            f"Correlated {len(sources)} upstream agent output(s) into a {len(timeline)}-event "
            f"timeline with {len(findings)} investigation finding(s) "
            f"({len(contradictions)} contradiction(s), {len(info_gaps)} information gap(s))."
        )
        return AgentDraftOutput(
            summary=summary,
            findings=findings,
            evidence=evidence,
            reasoning_steps=reasoning_steps,
            metrics={
                "sources_correlated": len(sources),
                "timeline_events": len(timeline),
                "corroborated_entities": multi_count,
                "correlated_entities": correlated_entities,
                "timeline": timeline[:30],
                "contradictions": contradictions,
                "missing_information": info_gaps,
            },
            warnings=info_gaps,
        )
