"""Phase 9.3 cross-source correlation service connecting flows, logs, CSVs, TI, and cases."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any

from app.config.logging_config import get_logger, redact_sensitive_text
from app.core.exceptions import WorkerCancelledError
from app.core.paths import AppPaths
from app.correlation.engine import (
    DEFAULT_CORRELATION_RULES,
    CorrelationEngine,
    CorrelationRule,
    NormalizedSecurityEvent,
)
from app.database.database import DatabaseManager
from app.services.threat_intel_service import ThreatIntelService

logger = get_logger("services.correlation")


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _epoch_iso(epoch: float) -> str:
    try:
        return datetime.fromtimestamp(float(epoch), tz=UTC).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return datetime.now(UTC).isoformat(timespec="seconds")


class CorrelationService:
    """Normalizes multi-source AEGIS artifacts and executes bounded event correlations."""

    def __init__(
        self,
        *,
        database: DatabaseManager,
        paths: AppPaths,
        threat_intel_service: ThreatIntelService,
        log_file: Path | None = None,
    ) -> None:
        self._database = database
        self._paths = paths
        self._ti = threat_intel_service
        self._log_file = Path(log_file) if log_file is not None else (paths.logs_dir / "aegis.log")

    def list_rules(self) -> list[dict[str, Any]]:
        """Expose configurable Phase 9.3 correlation rules for UI inspection."""
        return [
            {
                "rule_id": r.rule_id,
                "rule_name": r.rule_name,
                "description": r.description,
                "window_sec": r.window_sec,
                "min_events": r.min_events,
                "weight": r.weight,
                "enabled": r.enabled,
            }
            for r in DEFAULT_CORRELATION_RULES
        ]

    def list_runs(self, limit: int = 25):
        return self._database.list_correlation_runs(limit=limit)

    def get_run(self, run_id: int):
        return self._database.get_correlation_run(run_id)

    def list_links(self, *, correlation_run_id: int | None = None, limit: int = 100):
        return self._database.list_correlation_links(
            correlation_run_id=correlation_run_id, limit=limit
        )

    def run_correlation(
        self,
        *,
        title: str = "Cross-Source Security Correlation",
        window_sec: int = 300,
        enabled_rule_ids: list[str] | None = None,
        flow_limit: int = 300,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Collect normalized flows, CSV datasets, logs, investigations, and TI IOCs."""
        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Correlation run cancelled.")

        if progress_callback:
            progress_callback(15, "Collecting flows & ML predictions...")

        events: list[NormalizedSecurityEvent] = []
        candidate_indicators: set[str] = set()

        # 1. Network flows + latest predictions
        flows = self._database.query_flows(limit=flow_limit)
        preds = (
            self._database.get_latest_predictions_by_flow([f.id for f in flows]) if flows else {}
        )
        for f in flows:
            pred = preds.get(f.id)
            ml_cls = pred.predicted_class if pred else ""
            ml_conf = pred.confidence_or_probability if pred else None
            sev = (
                "high"
                if (ml_cls and ml_cls.upper() not in {"BENIGN", "NORMAL"} and (ml_conf or 0) >= 0.7)
                else ("medium" if ml_cls and ml_cls.upper() not in {"BENIGN", "NORMAL"} else "info")
            )
            src = (f.src_ip or "").strip().lower()
            dst = (f.dst_ip or "").strip().lower()
            if src:
                candidate_indicators.add(src)
            if dst:
                candidate_indicators.add(dst)
            raw_sig = f"flow:{f.id}:{f.src_ip}:{f.dst_ip}:{f.src_port}:{f.dst_port}:{f.first_seen}"
            events.append(
                NormalizedSecurityEvent(
                    event_uid=f"flow_{f.id}",
                    source_type="pcap_flow",
                    source_ref=f"flow#{f.id}",
                    source_hash=_digest(raw_sig),
                    timestamp_epoch=float(f.first_seen),
                    timestamp_iso=_epoch_iso(float(f.first_seen)),
                    src_ip=src,
                    dst_ip=dst,
                    protocol=f.protocol,
                    indicators=tuple(x for x in (src, dst) if x),
                    severity=sev,
                    ml_predicted_class=ml_cls,
                    ml_confidence=ml_conf,
                    summary=(
                        f"{f.protocol} {f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port} "
                        f"({f.total_packets} pkts)"
                        + (f" [ML={ml_cls}]" if ml_cls else "")
                    ),
                )
            )

        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Correlation cancelled.")
        if progress_callback:
            progress_callback(38, "Collecting imported CSV datasets & security logs...")

        # 2. CSV dataset imports
        for imp in self._database.list_dataset_imports(limit=25):
            ts = (
                imp.import_timestamp.timestamp()
                if imp.import_timestamp
                else datetime.now(UTC).timestamp()
            )
            events.append(
                NormalizedSecurityEvent(
                    event_uid=f"csv_{imp.id}",
                    source_type="csv_dataset",
                    source_ref=f"dataset_import#{imp.id}",
                    source_hash=str(imp.file_sha256 or _digest(imp.file_name))[:16],
                    timestamp_epoch=ts,
                    timestamp_iso=_epoch_iso(ts),
                    indicators=(imp.dataset_key.lower(), imp.file_name.lower()),
                    severity="info",
                    summary=(
                        f"CSV dataset {imp.file_name} ({imp.dataset_key}, {imp.total_rows} rows)"
                    ),
                )
            )

        # 3. Security / system log events from SQLite + recent log file tail
        for sys_ev in self._database.fetch_recent_events(limit=60):
            ts = (
                sys_ev.created_at.timestamp()
                if sys_ev.created_at
                else datetime.now(UTC).timestamp()
            )
            lvl = sys_ev.level.upper()
            sev = "high" if lvl == "ERROR" else ("medium" if lvl == "WARNING" else "info")
            events.append(
                NormalizedSecurityEvent(
                    event_uid=f"sysev_{sys_ev.id}",
                    source_type="security_log",
                    source_ref=f"system_event#{sys_ev.id}",
                    source_hash=_digest(f"{sys_ev.id}:{sys_ev.title}:{sys_ev.detail}"),
                    timestamp_epoch=ts,
                    timestamp_iso=_epoch_iso(ts),
                    severity=sev,
                    summary=f"[{lvl}] {redact_sensitive_text(sys_ev.title)}",
                )
            )

        if progress_callback:
            progress_callback(60, "Checking investigations & cached Threat Intel matches...")

        # 4. Historical investigations
        for inv in self._database.list_investigations(limit=25):
            ts = inv.started_at.timestamp() if inv.started_at else datetime.now(UTC).timestamp()
            inds: list[str] = []
            if inv.focus_indicator:
                inds.append(inv.focus_indicator.strip().lower())
                candidate_indicators.add(inv.focus_indicator.strip().lower())
            try:
                entities = json.loads(getattr(inv, "correlated_entities_json", "[]") or "[]")
            except json.JSONDecodeError:
                entities = []
            for ent in entities if isinstance(entities, list) else []:
                if isinstance(ent, dict) and ent.get("entity"):
                    val = str(ent["entity"]).strip().lower()
                    if val:
                        inds.append(val)
                        candidate_indicators.add(val)
            events.append(
                NormalizedSecurityEvent(
                    event_uid=inv.investigation_uid,
                    source_type="investigation",
                    source_ref=inv.investigation_uid,
                    source_hash=_digest(f"{inv.id}:{inv.investigation_uid}:{inv.status}"),
                    timestamp_epoch=ts,
                    timestamp_iso=_epoch_iso(ts),
                    indicators=tuple(dict.fromkeys(inds)),
                    severity="medium" if int(inv.suspicious_flow_count or 0) > 0 else "info",
                    summary=f"Investigation {inv.investigation_uid}: {inv.title} ({inv.status})",
                )
            )

        # 5. Offline Threat Intel IOC matches (both SQLite feed cache & local JSON catalog)
        cached_hits = self._database.match_cached_iocs_bulk(list(candidate_indicators))
        for hit in cached_hits:
            ts = hit.last_seen_at.timestamp() if hit.last_seen_at else datetime.now(UTC).timestamp()
            events.append(
                NormalizedSecurityEvent(
                    event_uid=f"ioc_cache_{hit.id}",
                    source_type="ioc_match",
                    source_ref=f"ti_ioc#{hit.id}:{hit.source_feed}",
                    source_hash=_digest(f"{hit.ioc_type}:{hit.canonical_value}:{hit.source_feed}"),
                    timestamp_epoch=ts,
                    timestamp_iso=_epoch_iso(ts),
                    indicators=(hit.canonical_value,),
                    severity=hit.severity,
                    summary=f"TI Cache ({hit.source_feed}): {hit.canonical_value} [{hit.ioc_type}]",
                )
            )

        local_cat = self._ti.load_local_catalog()
        local_map = {
            str(item.get("indicator", "")).strip().lower(): item
            for item in local_cat.get("entries", [])
            if isinstance(item, dict)
        }
        now_ts = datetime.now(UTC).timestamp()
        for tok in candidate_indicators:
            if tok in local_map:
                entry = local_map[tok]
                events.append(
                    NormalizedSecurityEvent(
                        event_uid=f"ioc_local_{_digest(tok)}",
                        source_type="ioc_match",
                        source_ref="local_indicators.json",
                        source_hash=_digest(f"local:{tok}:{entry.get('severity', '')}"),
                        timestamp_epoch=now_ts,
                        timestamp_iso=_epoch_iso(now_ts),
                        indicators=(tok,),
                        severity=str(entry.get("severity", "high")).lower(),
                        summary=f"Local IOC match: {tok} ({entry.get('category', 'ioc')})",
                    )
                )

        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Correlation cancelled before engine run.")
        if progress_callback:
            progress_callback(82, "Running sliding-window correlation rules...")

        enabled_set = set(enabled_rule_ids) if enabled_rule_ids is not None else None
        rules = [
            CorrelationRule(
                rule_id=r.rule_id,
                rule_name=r.rule_name,
                description=r.description,
                window_sec=window_sec if window_sec > 0 else r.window_sec,
                min_events=r.min_events,
                weight=r.weight,
                enabled=(r.rule_id in enabled_set) if enabled_set is not None else r.enabled,
            )
            for r in DEFAULT_CORRELATION_RULES
        ]
        engine = CorrelationEngine(rules=rules)
        result = engine.correlate(events, window_sec=window_sec)

        rec = self._database.save_correlation_run(
            title=title,
            window_sec=window_sec,
            rules_applied=result["rules_applied"],
            events_scanned=result["events_scanned"],
            clusters=result["clusters"],
            timeline=result["timeline"],
            summary=result["summary"],
        )
        self._database.record_system_event(
            level="INFO",
            source="services.correlation",
            title=f"Event Correlation Completed ({rec.correlation_uid})",
            detail=result["summary"],
            is_demo=False,
        )
        if progress_callback:
            progress_callback(100, f"Correlation complete: {len(result['clusters'])} cluster(s).")
        return {
            "run_id": rec.id,
            "correlation_uid": rec.correlation_uid,
            **result,
        }
