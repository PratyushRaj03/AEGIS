"""Agent 6: Incident Response Agent generating strictly defensive, non-destructive advice."""

from __future__ import annotations

import json
from threading import Event
from typing import Any

from app.agents.base import AgentDraftOutput, BaseSecurityAgent, ProgressCallback
from app.agents.llm_client import OllamaClient
from app.agents.schemas import AgentFinding, AgentInput, AgentMetadata, EvidenceItem, SeverityLevel
from app.config.logging_config import get_logger
from app.database.database import DatabaseManager

logger = get_logger("agents.incident_response")


def _safe_json_list(raw: str | None, *, run_id: int) -> list[Any]:
    try:
        parsed = json.loads(raw or "[]")
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError as exc:
        logger.warning("Ignoring corrupt findings_json on agent_run#%s: %s", run_id, exc)
        return []


class IncidentResponseAgent(BaseSecurityAgent):
    """Recommends prioritized defensive steps requiring human review without auto-execution."""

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
            agent_id="incident_response",
            name="Incident Response Agent",
            role="Defensive Advisory & Remediation Strategist",
            description=(
                "Synthesizes Investigation and detection findings into prioritized defensive "
                "recommendations with reasoning and analyst verification checklists. Never blocks "
                "traffic automatically, alters firewall/OS configuration, or runs active commands."
            ),
            data_sources=("agent_runs (investigation / upstream)", "explicit_context_findings"),
            default_parameters={
                "source_run_id": None,
                "include_low_severity": True,
            },
            defensive_policy=(
                "STRICTLY ADVISORY: Zero automated blocking, firewall mutation, or destructive "
                "execution is permitted."
            ),
        )

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:
        if parameters.get("source_run_id") is not None:
            self._parse_int_param(parameters, "source_run_id", 1, min_val=1)

    def _collect_findings(self, agent_input: AgentInput) -> tuple[list[dict[str, Any]], list[str]]:
        ctx_findings = agent_input.context_data.get("findings")
        if isinstance(ctx_findings, list) and ctx_findings:
            return [f for f in ctx_findings if isinstance(f, dict)], ["context_data:findings"]

        source_run_id = agent_input.parameters.get("source_run_id")
        if source_run_id is not None:
            row = self._database.get_agent_run(int(source_run_id))
            if row is not None:
                parsed = _safe_json_list(row.findings_json, run_id=row.id)
                return [f for f in parsed if isinstance(f, dict)], [
                    f"agent_run#{row.id} ({row.agent_id})"
                ]

        inv_runs = [
            r
            for r in self._database.list_agent_runs(agent_id="investigation", limit=5)
            if r.status == "completed"
        ]
        if inv_runs:
            latest = inv_runs[0]
            parsed = _safe_json_list(latest.findings_json, run_id=latest.id)
            if parsed:
                return [f for f in parsed if isinstance(f, dict)], [
                    f"agent_run#{latest.id} (investigation)"
                ]

        # Fallback: gather high/medium findings from individual completed runs
        collected: list[dict[str, Any]] = []
        sources: list[str] = []
        for aid in (
            "threat_detection",
            "network_monitoring",
            "log_analysis",
            "threat_intelligence",
        ):
            runs = [
                r
                for r in self._database.list_agent_runs(agent_id=aid, limit=3)
                if r.status == "completed"
            ]
            if runs:
                parsed = _safe_json_list(runs[0].findings_json, run_id=runs[0].id)
                if parsed:
                    collected.extend(item for item in parsed if isinstance(item, dict))
                    sources.append(f"agent_run#{runs[0].id} ({aid})")
        return collected, sources

    @staticmethod
    def _build_playbook_guidance(
        category: str, severity: str, title: str, refs: list[str]
    ) -> tuple[str, SeverityLevel, str, str]:
        cat = category.lower()
        if "contradiction_detected" in cat:
            return (
                f"P2 Evidence Reconciliation Required ({title})",
                "medium",
                (
                    "Conflicting upstream ML/TI/feedback signals require analyst arbitration; "
                    "automated confirmation is strictly blocked."
                ),
                (
                    "1. Review cited conflicting evidence_refs side-by-side. "
                    "2. Inspect raw flow metadata & model drift/threshold settings. "
                    "3. Record TP/FP analyst feedback before closing or escalating."
                ),
            )
        if "cross_source_correlation" in cat:
            return (
                f"P2 Correlated Cluster Review ({title})",
                "high" if severity in {"high", "critical"} else "medium",
                (
                    "Temporal or indicator co-occurrence detected across multiple stores; "
                    "verify whether activity shares an actual root cause."
                ),
                (
                    "1. Inspect linked flow/log/TI timestamps and source hashes. "
                    "2. Escalate to an Incident Report only if analyst verification "
                    "confirms malicious intent."
                ),
            )
        if "threat_intel_hit" in cat or "cross_agent_correlation" in cat:
            return (
                f"P1 Containment Review: Validate Corroborated Threat Indicator ({title})",
                "high",
                (
                    "Multiple signals or verified IOC feeds implicate this entity. Human analyst "
                    "review is required before any host isolation or perimeter egress rule change."
                ),
                (
                    "1. Verify source host ownership & legitimate business purpose. "
                    "2. Review full packet/flow timestamps in Network Monitor. "
                    "3. With SOC approval, stage defensive firewall/EDR containment ticket."
                ),
            )
        if (
            "ml_threat_prediction" in cat
            or "anomaly_score_outlier" in cat
            or "ml_attribute_cluster" in cat
        ):
            return (
                f"P2 Detection Triage: Verify ML Alert & Model Domain Context ({title})",
                "medium",
                (
                    "Trained Phase 3 ML models are sensitive to capture-specific "
                    "port/volume shifts; confirm ground truth flows before escalating."
                ),
                (
                    "1. Inspect model probability vs threshold or IsolationForest anomaly score. "
                    "2. Cross-check destination port and payload-less packet statistics. "
                    "3. Run Threat Intelligence lookup on destination IP."
                ),
            )
        if "port_scan_pattern" in cat or "packet_rate_burst" in cat or "asymmetric_flood" in cat:
            return (
                f"P2 Network Triage: Investigate Unusual Traffic Pattern ({title})",
                "medium",
                (
                    "Elevated fan-out or asymmetric packet rate can reflect scanning, "
                    "misconfigured services, or flood behavior."
                ),
                (
                    "1. Confirm whether initiator IP is an authorized vulnerability scanner. "
                    "2. Check firewall/router drop logs for matching destination ports."
                ),
            )
        if "log" in cat:
            return (
                f"P3 Subsystem Reliability & Security Review ({title})",
                "medium" if severity in {"high", "critical"} else "low",
                "Repeated error bursts or security-policy blocks require operator inspection.",
                (
                    "1. Open System Logs tab and filter around the burst timestamp. "
                    "2. Verify SQLite/model SHA-256 integrity if integrity errors appeared."
                ),
            )
        return (
            f"P4 Analyst Monitoring Hygiene ({title})",
            "info",
            "Informational visibility item with no immediate containment action required.",
            "Document observation in case notes and continue baseline monitoring.",
        )

    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        include_low = self._parse_bool_param(
            agent_input.parameters, "include_low_severity", True
        )
        if progress_callback:
            progress_callback(25, "[Incident Response] Loading investigation findings...")

        raw_findings, sources = self._collect_findings(agent_input)
        self._check_cancelled(cancel_event)

        if not raw_findings:
            return AgentDraftOutput(
                summary=(
                    "No investigation or upstream findings were found to anchor defensive actions. "
                    "AEGIS will not emit fabricated response playbooks without evidence."
                ),
                findings=[],
                evidence=[],
                reasoning_steps=[
                    "Inspected Investigation and upstream agent runs: 0 findings found."
                ],
                metrics={"recommendations_count": 0, "auto_actions_executed": 0},
                warnings=["No findings available; returned empty advisory state."],
            )

        recommendations: list[AgentFinding] = []
        evidence: list[EvidenceItem] = []

        if progress_callback:
            progress_callback(65, "[Incident Response] Prioritizing defensive recommendations...")

        for idx, item in enumerate(raw_findings, start=1):
            self._check_cancelled(cancel_event)
            sev = str(item.get("severity", "info")).lower()
            if not include_low and sev in {"info", "low"}:
                continue

            cat = str(item.get("category", "general"))
            title = str(item.get("title", f"Finding #{idx}"))
            refs = [str(r) for r in item.get("evidence_refs", [])]
            rec_title, rec_sev, reasoning, steps = self._build_playbook_guidance(
                cat, sev, title, refs
            )
            ev_id = f"ev_ir_input_{idx}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    source_type="advisory_input_finding",
                    source_id=str(item.get("finding_id", idx)),
                    summary=(
                        f"Anchored recommendation to '{title}' "
                        f"(severity={sev}, category={cat})."
                    ),
                    details={"upstream_finding": item, "automation_blocked": True},
                )
            )
            recommendations.append(
                AgentFinding(
                    finding_id=f"ir_rec_{idx}",
                    title=rec_title,
                    severity=rec_sev,
                    confidence=0.88,
                    category="defensive_recommendation",
                    description=f"Advisory action plan (Human Approval Required): {steps}",
                    reasoning=reasoning,
                    evidence_refs=[ev_id, *refs[:4]],
                    recommended_next_step=steps,
                    metadata={
                        "automation_policy": "ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED",
                        "auto_executed": False,
                        "is_verified_incident": False,
                        "cited_evidence_count": len(refs),
                    },
                )
            )

        reasoning_steps = [
            f"Loaded {len(raw_findings)} finding(s) from source(s): {', '.join(sources)}.",
            f"Generated {len(recommendations)} strictly non-destructive advisory item(s).",
            (
                "Confirmed defensive guardrail: 0 OS commands, firewall edits, "
                "or automatic blocks executed."
            ),
        ]
        summary = (
            f"Produced {len(recommendations)} prioritized defensive recommendation(s) from "
            f"{', '.join(sources)}. All actions are advisory only (0 automated mutations)."
        )
        return AgentDraftOutput(
            summary=summary,
            findings=recommendations,
            evidence=evidence,
            reasoning_steps=reasoning_steps,
            metrics={
                "sources": sources,
                "input_findings_evaluated": len(raw_findings),
                "recommendations_count": len(recommendations),
                "auto_actions_executed": 0,
            },
        )
