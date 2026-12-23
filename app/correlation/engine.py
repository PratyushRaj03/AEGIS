"""Deterministic Phase 9.3 cross-source correlation engine with anti-causality guards."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.config.logging_config import redact_sensitive_text

_CAUSAL_DISCLAIMER = (
    "Temporal, endpoint, or indicator co-occurrence only — does not prove causal "
    "compromise or confirm an incident without independent analyst verification."
)
_MAX_CORRELATION_EVENTS = 5_000
_MAX_CORRELATION_CLUSTERS = 200


@dataclass(slots=True)
class CorrelationRule:
    """Configurable correlation rule definition."""

    rule_id: str
    rule_name: str
    description: str
    window_sec: int = 300
    min_events: int = 2
    weight: float = 0.75
    enabled: bool = True


DEFAULT_CORRELATION_RULES: tuple[CorrelationRule, ...] = (
    CorrelationRule(
        rule_id="RULE_MULTI_SOURCE_IOC_COINCIDENCE",
        rule_name="Multi-Source Threat Intel Indicator Coincidence",
        description=(
            "Associates network flows, logs, or investigations sharing an active "
            "cached/local Threat Intelligence IOC inside the configured time window."
        ),
        window_sec=600,
        min_events=1,
        weight=0.82,
    ),
    CorrelationRule(
        rule_id="RULE_REPEATED_SUSPICIOUS_ENDPOINT",
        rule_name="Repeated Suspicious Endpoint Activity",
        description=(
            "Identifies hosts appearing repeatedly across suspicious ML flow predictions, "
            "high destination port diversity, or elevated volume within the time window."
        ),
        window_sec=300,
        min_events=2,
        weight=0.70,
    ),
    CorrelationRule(
        rule_id="RULE_LOG_FLOW_TEMPORAL_OVERLAP",
        rule_name="Security Log & Telemetry Temporal Overlap",
        description=(
            "Links WARNING/ERROR security events or validation failures occurring near "
            "anomalous traffic captures or ML flags."
        ),
        window_sec=300,
        min_events=2,
        weight=0.62,
    ),
    CorrelationRule(
        rule_id="RULE_CROSS_INVESTIGATION_RECURRENCE",
        rule_name="Recurring Indicator Across Investigations",
        description=(
            "Detects indicators appearing repeatedly across separate saved investigations "
            "or CSV dataset audits."
        ),
        window_sec=86_400,
        min_events=2,
        weight=0.68,
    ),
)


@dataclass(slots=True)
class NormalizedSecurityEvent:
    """Unified normalized security telemetry/log/intel event preserving provenance."""

    event_uid: str
    source_type: str  # pcap_flow, csv_dataset, security_log, investigation, ioc_match
    source_ref: str
    source_hash: str
    timestamp_epoch: float
    timestamp_iso: str
    src_ip: str = ""
    dst_ip: str = ""
    protocol: str = ""
    indicators: tuple[str, ...] = ()
    severity: str = "info"
    ml_predicted_class: str = ""
    ml_confidence: float | None = None
    summary: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def _hash_payload(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _epoch_to_iso(epoch: float) -> str:
    try:
        return datetime.fromtimestamp(float(epoch), tz=UTC).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return datetime.now(UTC).isoformat(timespec="seconds")


def _densest_time_window(
    events: list[NormalizedSecurityEvent], window_sec: int
) -> list[NormalizedSecurityEvent]:
    """Return the densest chronological event sub-window whose span <= window_sec."""
    if not events or window_sec <= 0:
        return list(events)
    ordered = sorted(events, key=lambda e: e.timestamp_epoch)
    best_slice: list[NormalizedSecurityEvent] = []
    left = 0
    for right in range(len(ordered)):
        while ordered[right].timestamp_epoch - ordered[left].timestamp_epoch > window_sec:
            left += 1
        span = right - left + 1
        if span > len(best_slice):
            best_slice = ordered[left : right + 1]
    return best_slice


class CorrelationEngine:
    """Deterministic sliding-window correlation engine across AEGIS stores."""

    def __init__(self, rules: list[CorrelationRule] | None = None) -> None:
        self._rules = list(rules) if rules is not None else list(DEFAULT_CORRELATION_RULES)

    @property
    def rules(self) -> list[CorrelationRule]:
        return list(self._rules)

    def correlate(
        self,
        events: list[NormalizedSecurityEvent],
        *,
        window_sec: int = 300,
    ) -> dict[str, Any]:
        """Correlate normalized events safely without causal fabrication or loops."""
        bounded = sorted(events[:_MAX_CORRELATION_EVENTS], key=lambda ev: ev.timestamp_epoch)
        if not bounded:
            return {
                "events_scanned": 0,
                "rules_applied": [r.rule_id for r in self._rules if r.enabled],
                "clusters": [],
                "timeline": [],
                "summary": (
                    "No telemetry, log, dataset, or threat-intel events available to correlate."
                ),
            }

        # Deduplicate raw events by immutable (source_type, source_ref, source_hash)
        seen_events: set[tuple[str, str, str]] = set()
        deduped: list[NormalizedSecurityEvent] = []
        for ev in bounded:
            key = (ev.source_type, ev.source_ref, ev.source_hash)
            if key in seen_events:
                continue
            seen_events.add(key)
            deduped.append(ev)

        active_rules = {r.rule_id: r for r in self._rules if r.enabled}
        clusters: list[dict[str, Any]] = []
        seen_cluster_sigs: set[tuple[str, str, tuple[str, ...]]] = set()

        def _add_cluster(
            *,
            rule: CorrelationRule,
            title: str,
            indicator: str,
            severity: str,
            confidence: float,
            matched_events: list[NormalizedSecurityEvent],
            explanation: str,
        ) -> None:
            if len(clusters) >= _MAX_CORRELATION_CLUSTERS:
                return
            ev_refs = sorted({f"{e.source_type}:{e.source_ref}" for e in matched_events})[:40]
            sig = (rule.rule_id, indicator, tuple(ev_refs))
            if sig in seen_cluster_sigs:
                return
            seen_cluster_sigs.add(sig)
            cluster_hash = _hash_payload(f"{rule.rule_id}|{indicator}|{'|'.join(ev_refs)}")
            ml_scores = [e.ml_confidence for e in matched_events if e.ml_confidence is not None]
            clusters.append(
                {
                    "cluster_uid": f"corr_{cluster_hash}",
                    "rule_id": rule.rule_id,
                    "rule_name": rule.rule_name,
                    "title": redact_sensitive_text(title),
                    "severity": severity,
                    "correlation_confidence": round(min(0.95, max(0.1, confidence)), 4),
                    "ml_confidence_mean": (
                        round(sum(ml_scores) / len(ml_scores), 4) if ml_scores else None
                    ),
                    "primary_indicator": indicator,
                    "event_count": len(matched_events),
                    "source_types": sorted({e.source_type for e in matched_events}),
                    "evidence_refs": [
                        {
                            "source_type": e.source_type,
                            "source_ref": e.source_ref,
                            "source_hash": e.source_hash,
                            "timestamp": e.timestamp_iso,
                            "summary": redact_sensitive_text(e.summary)[:220],
                        }
                        for e in matched_events[:25]
                    ],
                    "window_start": matched_events[0].timestamp_iso,
                    "window_end": matched_events[-1].timestamp_iso,
                    "explanation": redact_sensitive_text(explanation),
                    "causal_disclaimer": _CAUSAL_DISCLAIMER,
                }
            )

        # Group events by indicator token (IP / domain / hash / CVE / dataset / protocol)
        by_indicator: dict[str, list[NormalizedSecurityEvent]] = defaultdict(list)
        for ev in deduped:
            tokens = {t for t in (*ev.indicators, ev.src_ip, ev.dst_ip) if t}
            for tok in tokens:
                by_indicator[tok.lower()].append(ev)

        # Rule 1: Multi-source IOC coincidence (time-window overlap or active cache indicator match)
        r1 = active_rules.get("RULE_MULTI_SOURCE_IOC_COINCIDENCE")
        if r1 is not None:
            eff_win = max(window_sec, r1.window_sec)
            for tok, grp in sorted(by_indicator.items()):
                ioc_evs = [e for e in grp if e.source_type == "ioc_match"]
                non_ioc = [e for e in grp if e.source_type != "ioc_match"]
                if not ioc_evs or not non_ioc:
                    continue
                temporal_hits = [
                    e
                    for e in non_ioc
                    if any(abs(e.timestamp_epoch - ie.timestamp_epoch) <= eff_win for ie in ioc_evs)
                ]
                matched_hits = temporal_hits or [
                    e for e in non_ioc if e.source_type in {"pcap_flow", "investigation"}
                ]
                if not matched_hits:
                    continue
                combined = sorted(
                    [*ioc_evs[:5], *matched_hits[:15]],
                    key=lambda x: x.timestamp_epoch,
                )
                srcs = sorted({e.source_type for e in combined})
                conf = min(0.92, r1.weight * (0.75 + 0.08 * len(srcs)))
                sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
                max_sev = max(combined, key=lambda x: sev_order.get(x.severity, 0)).severity
                timing_note = (
                    f"within {eff_win}s window"
                    if temporal_hits
                    else "via active Threat Intelligence cache across capture timeframe"
                )
                _add_cluster(
                    rule=r1,
                    title=f"TI Coincidence on {tok} across {len(srcs)} source types",
                    indicator=tok,
                    severity=max_sev if max_sev in {"high", "critical"} else "high",
                    confidence=conf,
                    matched_events=combined,
                    explanation=(
                        f"Indicator '{tok}' matched cached/local Threat Intelligence {timing_note} "
                        f"across {len(matched_hits)} local telemetry/investigation record(s) "
                        f"({', '.join(srcs)})."
                    ),
                )

        # Rule 2: Repeated suspicious ML endpoints inside sliding time window
        r2 = active_rules.get("RULE_REPEATED_SUSPICIOUS_ENDPOINT")
        if r2 is not None:
            eff_win = min(window_sec, r2.window_sec) if window_sec > 0 else r2.window_sec
            for tok, grp in sorted(by_indicator.items()):
                susp_flows = [
                    e
                    for e in grp
                    if e.source_type == "pcap_flow"
                    and e.ml_predicted_class
                    and e.ml_predicted_class.upper() not in {"BENIGN", "NORMAL"}
                ]
                if len(susp_flows) >= max(2, r2.min_events):
                    dense = _densest_time_window(susp_flows, max(60, eff_win))
                    if len(dense) >= max(2, r2.min_events):
                        conf = min(0.88, 0.55 + 0.05 * min(len(dense), 6))
                        _add_cluster(
                            rule=r2,
                            title=f"Repeated ML-Flagged Flows on {tok} ({len(dense)} events)",
                            indicator=tok,
                            severity="medium" if len(dense) < 5 else "high",
                            confidence=conf,
                            matched_events=dense[:20],
                            explanation=(
                                f"Endpoint '{tok}' occurred in {len(dense)} ML-flagged flows "
                                f"inside a {max(60, eff_win)}s window. ML confidence preserved "
                                "separately without implying confirmed host compromise."
                            ),
                        )

        # Rule 3: Security log warning/error overlap with telemetry capture / ML alerts
        r3 = active_rules.get("RULE_LOG_FLOW_TEMPORAL_OVERLAP")
        if r3 is not None:
            log_evs = [
                e
                for e in deduped
                if e.source_type == "security_log" and e.severity in {"medium", "high", "critical"}
            ]
            flow_or_ds = [
                e for e in deduped if e.source_type in {"pcap_flow", "csv_dataset"}
            ]
            if log_evs and flow_or_ds:
                eff_win = max(
                    60,
                    min(window_sec, r3.window_sec) if window_sec > 0 else r3.window_sec,
                )
                overlapping: list[NormalizedSecurityEvent] = []
                for le in log_evs[:20]:
                    if any(
                        abs(le.timestamp_epoch - fe.timestamp_epoch) <= eff_win
                        for fe in flow_or_ds
                    ):
                        overlapping.append(le)
                if overlapping:
                    sample_flows = flow_or_ds[:8]
                    combined = sorted(
                        [*overlapping[:8], *sample_flows],
                        key=lambda x: x.timestamp_epoch,
                    )
                    if len(combined) >= r3.min_events:
                        _add_cluster(
                            rule=r3,
                            title=f"Temporal Overlap: {len(overlapping)} Log Alert(s) & Traffic",
                            indicator="temporal_log_flow_window",
                            severity="medium",
                            confidence=0.60,
                            matched_events=combined,
                            explanation=(
                                f"{len(overlapping)} warning/error security event(s) overlapped "
                                f"within {eff_win}s of ingested network telemetry or datasets."
                            ),
                        )

        # Rule 4: Cross-investigation recurrence within configured window
        r4 = active_rules.get("RULE_CROSS_INVESTIGATION_RECURRENCE")
        if r4 is not None:
            eff_win = max(window_sec, r4.window_sec)
            for tok, grp in sorted(by_indicator.items()):
                inv_or_ds = [e for e in grp if e.source_type in {"investigation", "csv_dataset"}]
                window_slice = _densest_time_window(inv_or_ds, eff_win)
                distinct_refs = {e.source_ref for e in window_slice}
                if len(distinct_refs) >= max(2, r4.min_events):
                    _add_cluster(
                        rule=r4,
                        title=f"Recurring Indicator '{tok}' Across {len(distinct_refs)} Records",
                        indicator=tok,
                        severity="medium",
                        confidence=min(0.85, 0.55 + 0.08 * len(distinct_refs)),
                        matched_events=window_slice[:15],
                        explanation=(
                            f"Indicator '{tok}' recurs across {len(distinct_refs)} independent "
                            f"investigations/datasets inside a {eff_win}s window."
                        ),
                    )

        timeline = [
            {
                "timestamp": ev.timestamp_iso,
                "source_type": ev.source_type,
                "source_ref": ev.source_ref,
                "source_hash": ev.source_hash,
                "severity": ev.severity,
                "summary": redact_sensitive_text(ev.summary)[:260],
                "indicators": list(ev.indicators[:6]),
            }
            for ev in deduped[:250]
        ]

        summary = (
            f"Scanned {len(deduped)} normalized event(s) across "
            f"{len({e.source_type for e in deduped})} source type(s); "
            f"identified {len(clusters)} non-causal correlation cluster(s)."
        )
        return {
            "events_scanned": len(deduped),
            "rules_applied": sorted(active_rules.keys()),
            "clusters": clusters,
            "timeline": timeline,
            "summary": summary,
        }
