"""Agent 3: Log Analysis Agent correlating rotating application logs and SQLite events."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from threading import Event
from typing import Any

from app.agents.base import AgentDraftOutput, BaseSecurityAgent, ProgressCallback
from app.agents.llm_client import OllamaClient
from app.agents.schemas import AgentFinding, AgentInput, AgentMetadata, EvidenceItem
from app.config.logging_config import redact_sensitive_text
from app.core.exceptions import AgentError
from app.database.database import DatabaseManager

_LOG_LINE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s*\|\s*"
    r"(?P<level>[A-Z]+)\s*\|\s*(?P<module>[^|]+)\|\s*(?P<message>.+)$"
)
_SUSPICIOUS_KEYWORDS = (
    "checksum mismatch",
    "security policy blocked",
    "integrity",
    "unauthorized",
    "failed",
    "corruption",
    "leakage",
    "outside permitted",
    "authentication",
)


class LogAnalysisAgent(BaseSecurityAgent):
    """Analyzes rotating structured logs and SQLite SystemEventRecord history."""

    def __init__(
        self,
        *,
        database: DatabaseManager,
        log_file: Path,
        llm_client: OllamaClient | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client)
        self._database = database
        self._log_file = Path(log_file)

    @property
    def metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id="log_analysis",
            name="Log Analysis Agent",
            role="System & Security Log Correlation Analyst",
            description=(
                "Parses AEGIS structured rotating logs and SQLite SystemEventRecord entries "
                "to detect error/warning bursts, repeated subsystem failures, security-policy "
                "blocks, and temporally correlated events without exposing sensitive secrets."
            ),
            data_sources=("logs/aegis.log", "system_events"),
            default_parameters={
                "max_lines": 1000,
                "include_db_events": True,
                "failure_burst_threshold": 3,
                "time_window_minutes": 10,
                "level_filter": "ALL",
            },
        )

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:
        self._parse_int_param(parameters, "max_lines", 1000, min_val=10, max_val=20_000)
        self._parse_int_param(parameters, "failure_burst_threshold", 3, min_val=2)
        self._parse_int_param(parameters, "time_window_minutes", 10, min_val=1, max_val=1440)
        level_filter = str(parameters.get("level_filter", "ALL")).strip().upper()
        if level_filter not in {"ALL", "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise AgentError(
                f"Invalid level_filter '{level_filter}'; expected ALL/DEBUG/INFO/WARNING/ERROR."
            )

    @staticmethod
    def _parse_timestamp(raw_ts: str) -> datetime | None:
        cleaned = raw_ts.strip().replace("T", " ")
        try:
            return datetime.strptime(cleaned, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None

    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        params = agent_input.parameters
        max_lines = int(params.get("max_lines", 1000))
        include_db = self._parse_bool_param(params, "include_db_events", True)
        burst_thresh = int(params.get("failure_burst_threshold", 3))
        window_min = int(params.get("time_window_minutes", 10))
        level_filter = str(params.get("level_filter", "ALL")).strip().upper()

        if progress_callback:
            progress_callback(25, "[Log Analysis] Reading rotating log entries...")

        log_entries: list[dict[str, Any]] = []
        malformed_lines = 0
        warnings: list[str] = []

        if self._log_file.exists() and self._log_file.is_file():
            # Stream log line-by-line keeping only the last max_lines in memory
            with self._log_file.open("r", encoding="utf-8", errors="replace") as handle:
                tail_rows = deque(enumerate(handle, start=1), maxlen=max_lines)

            for idx, raw_line in tail_rows:
                self._check_cancelled(cancel_event)
                line = raw_line.rstrip("\r\n")
                if not line.strip():
                    continue
                match = _LOG_LINE_RE.match(line)
                if not match:
                    malformed_lines += 1
                    continue
                level = match.group("level").strip().upper()
                if level_filter != "ALL" and level != level_filter:
                    continue
                ts_str = match.group("timestamp").strip()
                log_entries.append(
                    {
                        "line_no": idx,
                        "timestamp": ts_str,
                        "dt": self._parse_timestamp(ts_str),
                        "level": level,
                        "module": match.group("module").strip(),
                        "message": redact_sensitive_text(match.group("message").strip()),
                    }
                )
        else:
            warnings.append(f"Log file '{self._log_file.name}' not found; analyzed DB events only.")

        db_events = self._database.fetch_recent_events(limit=100) if include_db else []
        self._check_cancelled(cancel_event)

        if progress_callback:
            progress_callback(
                58, "[Log Analysis] Correlating failure bursts & security patterns..."
            )

        reasoning_steps = [
            f"Parsed {len(log_entries)} structured log entry/entries "
            f"(skipped {malformed_lines} non-matching/traceback continuation line(s)).",
            f"Loaded {len(db_events)} SQLite SystemEventRecord row(s) for temporal correlation.",
        ]

        findings: list[AgentFinding] = []
        evidence: list[EvidenceItem] = []

        # 1. Repeated ERROR/WARNING by subsystem module
        by_module_bad: dict[str, list[dict[str, Any]]] = defaultdict(list)
        bad_timed: list[dict[str, Any]] = []
        keyword_hits: list[dict[str, Any]] = []

        for entry in log_entries:
            self._check_cancelled(cancel_event)
            is_bad = entry["level"] in {"ERROR", "WARNING", "CRITICAL"}
            msg_lower = entry["message"].lower()
            matched_kw = [kw for kw in _SUSPICIOUS_KEYWORDS if kw in msg_lower]
            if matched_kw and is_bad:
                keyword_hits.append({**entry, "keywords": matched_kw})
            if is_bad:
                by_module_bad[entry["module"]].append(entry)
                if entry["dt"] is not None:
                    bad_timed.append(entry)

        for module_name, items in sorted(
            by_module_bad.items(), key=lambda kv: len(kv[1]), reverse=True
        ):
            if len(items) >= burst_thresh:
                ev_id = f"ev_log_mod_{len(evidence) + 1}"
                sample = items[-5:]
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        source_type="system_log_group",
                        source_id=module_name,
                        timestamp=sample[-1]["timestamp"],
                        summary=(
                            f"Module '{module_name}' logged {len(items)} ERROR/WARNING entries "
                            f"(latest: {sample[-1]['message'][:120]})."
                        ),
                        details={
                            "module": module_name,
                            "count": len(items),
                            "line_numbers": [x["line_no"] for x in sample],
                            "samples": [
                                f"[{x['timestamp']}] {x['level']}: {x['message'][:160]}"
                                for x in sample
                            ],
                        },
                    )
                )
                has_errors = any(x["level"] in {"ERROR", "CRITICAL"} for x in items)
                findings.append(
                    AgentFinding(
                        finding_id=f"log_mod_{len(findings) + 1}",
                        title=f"Repeated Warnings/Errors in Subsystem '{module_name}'",
                        severity="high"
                        if has_errors and len(items) >= burst_thresh * 2
                        else "medium",
                        confidence=0.84,
                        category="subsystem_failure_pattern",
                        description=(
                            f"Detected {len(items)} warning/error records from '{module_name}' "
                            f"(threshold: {burst_thresh})."
                        ),
                        reasoning=(
                            f"Aggregated log lines {[x['line_no'] for x in sample]}; "
                            f"latest level={sample[-1]['level']}."
                        ),
                        evidence_refs=[ev_id],
                        recommended_next_step=(
                            "Review subsystem health in System Logs and verify job integrity."
                        ),
                    )
                )

        # 2. Temporal window burst correlation (log bursts + nearby SQLite events)
        bad_timed.sort(key=lambda e: e["dt"])
        window_sec = window_min * 60
        if len(bad_timed) >= burst_thresh:
            left = 0
            best_cluster: list[dict[str, Any]] = []
            for right, item in enumerate(bad_timed):
                while (item["dt"] - bad_timed[left]["dt"]).total_seconds() > window_sec:
                    left += 1
                if (right - left + 1) > len(best_cluster):
                    best_cluster = bad_timed[left : right + 1]

            if len(best_cluster) >= burst_thresh:
                start_dt = best_cluster[0]["dt"]
                end_dt = best_cluster[-1]["dt"]
                correlated_db = [
                    ev
                    for ev in db_events
                    if ev.created_at is not None
                    and abs((ev.created_at.replace(tzinfo=None) - start_dt).total_seconds())
                    <= window_sec
                ]
                ev_id = f"ev_log_burst_{len(evidence) + 1}"
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        source_type="log_temporal_cluster",
                        source_id=f"lines_{best_cluster[0]['line_no']}_{best_cluster[-1]['line_no']}",
                        timestamp=best_cluster[-1]["timestamp"],
                        summary=(
                            f"Burst of {len(best_cluster)} ERROR/WARNING logs between "
                            f"{best_cluster[0]['timestamp']} and {best_cluster[-1]['timestamp']} "
                            f"correlated with {len(correlated_db)} SQLite system event(s)."
                        ),
                        details={
                            "burst_count": len(best_cluster),
                            "window_start": start_dt.isoformat(),
                            "window_end": end_dt.isoformat(),
                            "correlated_db_event_ids": [ev.id for ev in correlated_db[:10]],
                        },
                    )
                )
                burst_len = len(best_cluster)
                findings.append(
                    AgentFinding(
                        finding_id="log_temporal_burst_1",
                        title=f"Temporal Error/Warning Burst ({burst_len} events / {window_min}m)",
                        severity="high" if burst_len >= burst_thresh * 2 else "medium",
                        confidence=0.86,
                        category="temporal_log_burst",
                        description=(
                            f"{burst_len} warnings/errors occurred in {window_min} min; "
                            f"correlated with {len(correlated_db)} SQLite event(s)."
                        ),
                        reasoning=(
                            f"Sliding {window_min}-minute window clustered entries between "
                            f"{best_cluster[0]['timestamp']} and {best_cluster[-1]['timestamp']}."
                        ),
                        evidence_refs=[ev_id],
                    )
                )

        # 3. High-signal security/integrity keywords in logs
        for hit in keyword_hits[:5]:
            ev_id = f"ev_log_kw_{hit['line_no']}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    source_type="system_log_line",
                    source_id=hit["line_no"],
                    timestamp=hit["timestamp"],
                    summary=f"Line {hit['line_no']} ({hit['level']}): {hit['message'][:180]}",
                    details={"keywords": hit["keywords"], "module": hit["module"]},
                )
            )
            findings.append(
                AgentFinding(
                    finding_id=f"log_kw_{hit['line_no']}",
                    title=f"Security/Integrity Log Event at Line {hit['line_no']}",
                    severity="high"
                    if "checksum" in hit["keywords"] or "blocked" in hit["keywords"]
                    else "medium",
                    confidence=0.88,
                    category="security_log_indicator",
                    description=f"Matched indicator(s) {hit['keywords']}: {hit['message'][:200]}",
                    reasoning=(
                        f"Log pattern match on '{hit['module']}' at {hit['timestamp']}."
                    ),
                    evidence_refs=[ev_id],
                )
            )

        level_counts: dict[str, int] = defaultdict(int)
        for item in log_entries:
            level_counts[item["level"]] += 1

        summary = (
            f"Analyzed {len(log_entries)} log line(s) and {len(db_events)} SQLite system event(s). "
            f"Identified {len(findings)} log anomaly/correlation finding(s)."
        )
        return AgentDraftOutput(
            summary=summary,
            findings=findings,
            evidence=evidence,
            reasoning_steps=reasoning_steps,
            metrics={
                "log_lines_parsed": len(log_entries),
                "malformed_lines_skipped": malformed_lines,
                "db_events_inspected": len(db_events),
                "level_counts": dict(level_counts),
                "findings_total": len(findings),
            },
            warnings=warnings,
        )
