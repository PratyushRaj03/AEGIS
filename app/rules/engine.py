"""Deterministic defensive detection rules & behavioral analytics without ML dependency."""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

_NON_CAUSAL_CAVEAT = (
    "Deterministic behavioral rule match highlights an observable heuristic anomaly pattern; "
    "it does NOT prove malicious intent or root causality without corroborating evidence."
)

_EXPECTED_SERVICE_PORTS = {
    "TCP": {
        20,
        21,
        22,
        25,
        53,
        80,
        110,
        123,
        143,
        443,
        465,
        587,
        993,
        995,
        3306,
        3389,
        5432,
        8080,
        8443,
    },
    "UDP": {53, 67, 68, 123, 161, 443, 500, 1900, 4500, 5353},
    "ICMP": {0},
}


@dataclass(frozen=True, slots=True)
class BuiltinRuleSpec:
    """Declarative specification for one built-in defensive behavioral rule."""

    rule_uid: str
    name: str
    description: str
    severity: str
    category: str
    conditions: dict[str, Any]
    window_sec: int
    threshold_val: float
    required_evidence: tuple[str, ...]
    version: int = 1
    provenance: str = "aegis.builtin.v1"


@dataclass(slots=True)
class RuleEvaluationHit:
    """Structured output of matching a deterministic detection rule."""

    match_uid: str
    rule_uid: str
    rule_name: str
    rule_version: int
    severity: str
    confidence: float
    flow_id: int | None
    src_ip: str | None
    dst_ip: str | None
    explanation: str
    uncertainty_note: str = _NON_CAUSAL_CAVEAT
    evidence_refs: list[str] = field(default_factory=list)


BUILTIN_RULES: tuple[BuiltinRuleSpec, ...] = (
    BuiltinRuleSpec(
        rule_uid="AEGIS-RULE-001",
        name="Repeated Failed or Short Probe Connections",
        description=(
            "Flags source endpoints generating repeated low-packet/short-duration flows "
            "or RST/SYN-dominated probes within a bounded observation window."
        ),
        severity="Medium",
        category="port_sweep_or_probe",
        conditions={"min_short_flows": 5, "max_bytes_per_flow": 300},
        window_sec=300,
        threshold_val=5.0,
        required_evidence=("src_ip", "packet_count", "total_bytes", "first_seen"),
    ),
    BuiltinRuleSpec(
        rule_uid="AEGIS-RULE-002",
        name="Unusual Connection Burst Volume",
        description=(
            "Detects sudden connection burst density from a single source endpoint "
            "within a rolling time window."
        ),
        severity="High",
        category="connection_burst",
        conditions={"min_flows_in_window": 8},
        window_sec=120,
        threshold_val=8.0,
        required_evidence=("src_ip", "flow_id", "first_seen"),
    ),
    BuiltinRuleSpec(
        rule_uid="AEGIS-RULE-003",
        name="Unexpected Protocol/Port Combination",
        description=(
            "Highlights flows carrying common application transport on uncommon or "
            "mismatched ports."
        ),
        severity="Low",
        category="protocol_anomaly",
        conditions={"high_port_cutoff": 10000, "min_bytes": 1024},
        window_sec=300,
        threshold_val=1024.0,
        required_evidence=("protocol", "dst_port", "total_bytes"),
    ),
    BuiltinRuleSpec(
        rule_uid="AEGIS-RULE-004",
        name="Suspicious DNS Packet Burst or Payload Size",
        description=(
            "Detects DNS (port 53) flows exhibiting unusually large packet sizes or high rate "
            "consistent with tunneling or amplification patterns."
        ),
        severity="Medium",
        category="dns_anomaly",
        conditions={"port": 53, "min_total_bytes": 4096, "min_packet_count": 20},
        window_sec=300,
        threshold_val=4096.0,
        required_evidence=("dst_port", "total_bytes", "packet_count"),
    ),
    BuiltinRuleSpec(
        rule_uid="AEGIS-RULE-005",
        name="Unusual Outbound Data Transfer Volume",
        description=(
            "Flags single-flow or endpoint outbound byte volume exceeding configured threshold."
        ),
        severity="High",
        category="outbound_transfer_spike",
        conditions={"min_outbound_bytes": 500_000},
        window_sec=300,
        threshold_val=500_000.0,
        required_evidence=("src_ip", "dst_ip", "total_bytes"),
    ),
    BuiltinRuleSpec(
        rule_uid="AEGIS-RULE-006",
        name="Local Threat Intelligence IOC Match",
        description=(
            "Matches flow source or destination IP directly against cached Threat Intel IOCs."
        ),
        severity="High",
        category="ioc_match",
        conditions={"match_cached_iocs": True},
        window_sec=300,
        threshold_val=1.0,
        required_evidence=("src_ip", "dst_ip", "ioc_value"),
    ),
    BuiltinRuleSpec(
        rule_uid="AEGIS-RULE-007",
        name="Recurring Multi-Window Endpoint Activity",
        description=(
            "Identifies endpoints recurring across multiple separate time buckets or cases."
        ),
        severity="Medium",
        category="recurring_activity",
        conditions={"min_distinct_windows": 2, "bucket_sec": 60},
        window_sec=600,
        threshold_val=2.0,
        required_evidence=("src_ip", "first_seen"),
    ),
)


def _as_epoch(val: Any) -> float:
    if isinstance(val, datetime):
        return val.timestamp()
    if isinstance(val, (int, float)):
        return float(val)
    return 0.0


def _dense_window_count(timestamps: list[float], window_sec: int) -> int:
    if not timestamps:
        return 0
    ordered = sorted(timestamps)
    best = 1
    left = 0
    for right, ts in enumerate(ordered):
        while ts - ordered[left] > window_sec:
            left += 1
        best = max(best, right - left + 1)
    return best


class DetectionRuleEngine:
    """Evaluates configurable deterministic rules over standardized flow dictionaries."""

    def evaluate(
        self,
        *,
        rules: list[dict[str, Any]],
        flows: list[dict[str, Any]],
        known_iocs: set[str] | None = None,
    ) -> list[RuleEvaluationHit]:
        """Evaluate enabled rules against flow dicts deterministically."""
        if not flows or not rules:
            return []

        ioc_set = {x.strip().lower() for x in (known_iocs or set()) if x}
        by_src_short: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_src_all: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for fl in flows:
            src = str(fl.get("src_ip") or "").strip()
            if src:
                by_src_all[src].append(fl)
                tbytes = int(fl.get("total_bytes") or 0)
                pkts = int(fl.get("packet_count") or 0)
                if tbytes <= 300 or pkts <= 3:
                    by_src_short[src].append(fl)

        hits: list[RuleEvaluationHit] = []
        for rule in rules:
            if not rule.get("enabled", True):
                continue
            uid = str(rule["rule_uid"])
            name = str(rule["name"])
            ver = int(rule.get("version") or 1)
            sev = str(rule.get("severity") or "Medium")
            cat = str(rule.get("category") or "")
            window_sec = max(10, int(rule.get("window_sec") or 300))
            thresh = float(rule.get("threshold_val") or 1.0)
            conds = rule.get("conditions")
            if isinstance(conds, str):
                try:
                    conds = json.loads(conds)
                except json.JSONDecodeError:
                    conds = {}
            conds = conds if isinstance(conds, dict) else {}

            if cat == "port_sweep_or_probe":
                max_b = int(conds.get("max_bytes_per_flow", 300))
                req_cnt = max(2, int(thresh))
                for src, items in by_src_all.items():
                    short_items = [x for x in items if int(x.get("total_bytes") or 0) <= max_b]
                    ts_list = [_as_epoch(x.get("first_seen")) for x in short_items]
                    dense = _dense_window_count(ts_list, window_sec)
                    if dense >= req_cnt:
                        rep = short_items[0]
                        hits.append(
                            RuleEvaluationHit(
                                match_uid=str(uuid.uuid4()),
                                rule_uid=uid,
                                rule_name=name,
                                rule_version=ver,
                                severity=sev,
                                confidence=min(0.95, 0.55 + 0.04 * (dense - req_cnt)),
                                flow_id=rep.get("id"),
                                src_ip=src,
                                dst_ip=rep.get("dst_ip"),
                                explanation=(
                                    f"Source {src} produced {dense} low-byte probe flows "
                                    f"(<= {max_b} B) within {window_sec}s (threshold={req_cnt})."
                                ),
                                evidence_refs=[
                                    f"flow:{x.get('id')}" for x in short_items[:5] if x.get("id")
                                ],
                            )
                        )

            elif cat == "connection_burst":
                req_cnt = max(2, int(thresh))
                for src, items in by_src_all.items():
                    ts_list = [_as_epoch(x.get("first_seen")) for x in items]
                    dense = _dense_window_count(ts_list, window_sec)
                    if dense >= req_cnt:
                        rep = items[0]
                        hits.append(
                            RuleEvaluationHit(
                                match_uid=str(uuid.uuid4()),
                                rule_uid=uid,
                                rule_name=name,
                                rule_version=ver,
                                severity=sev,
                                confidence=min(0.95, 0.60 + 0.03 * (dense - req_cnt)),
                                flow_id=rep.get("id"),
                                src_ip=src,
                                dst_ip=rep.get("dst_ip"),
                                explanation=(
                                    f"Source {src} reached burst density of {dense} flows "
                                    f"in {window_sec}s (threshold={req_cnt})."
                                ),
                                evidence_refs=[
                                    f"flow:{x.get('id')}" for x in items[:5] if x.get("id")
                                ],
                            )
                        )

            elif cat == "protocol_anomaly":
                cutoff = int(conds.get("high_port_cutoff", 10000))
                min_bytes = int(thresh)
                for fl in flows:
                    proto = str(fl.get("protocol") or "").upper()
                    dport = int(fl.get("dst_port") or 0)
                    tbytes = int(fl.get("total_bytes") or 0)
                    known_ports = _EXPECTED_SERVICE_PORTS.get(proto, set())
                    if dport >= cutoff and dport not in known_ports and tbytes >= min_bytes:
                        hits.append(
                            RuleEvaluationHit(
                                match_uid=str(uuid.uuid4()),
                                rule_uid=uid,
                                rule_name=name,
                                rule_version=ver,
                                severity=sev,
                                confidence=0.58,
                                flow_id=fl.get("id"),
                                src_ip=fl.get("src_ip"),
                                dst_ip=fl.get("dst_ip"),
                                explanation=(
                                    f"Observed {proto} flow to uncommon port {dport} "
                                    f"transferring {tbytes} bytes (threshold={min_bytes})."
                                ),
                                evidence_refs=[f"flow:{fl.get('id')}"] if fl.get("id") else [],
                            )
                        )

            elif cat == "dns_anomaly":
                target_port = int(conds.get("port", 53))
                min_bytes = int(thresh)
                min_pkts = int(conds.get("min_packet_count", 20))
                for fl in flows:
                    dport = int(fl.get("dst_port") or 0)
                    sport = int(fl.get("src_port") or 0)
                    tbytes = int(fl.get("total_bytes") or 0)
                    pkts = int(fl.get("packet_count") or 0)
                    if (dport == target_port or sport == target_port) and (
                        tbytes >= min_bytes or pkts >= min_pkts
                    ):
                        hits.append(
                            RuleEvaluationHit(
                                match_uid=str(uuid.uuid4()),
                                rule_uid=uid,
                                rule_name=name,
                                rule_version=ver,
                                severity=sev,
                                confidence=0.72,
                                flow_id=fl.get("id"),
                                src_ip=fl.get("src_ip"),
                                dst_ip=fl.get("dst_ip"),
                                explanation=(
                                    f"DNS port {target_port} flow transferred {tbytes} bytes "
                                    f"across {pkts} packets."
                                ),
                                evidence_refs=[f"flow:{fl.get('id')}"] if fl.get("id") else [],
                            )
                        )

            elif cat == "outbound_transfer_spike":
                min_bytes = int(thresh)
                for fl in flows:
                    tbytes = int(fl.get("total_bytes") or 0)
                    if tbytes >= min_bytes:
                        hits.append(
                            RuleEvaluationHit(
                                match_uid=str(uuid.uuid4()),
                                rule_uid=uid,
                                rule_name=name,
                                rule_version=ver,
                                severity=sev,
                                confidence=0.78,
                                flow_id=fl.get("id"),
                                src_ip=fl.get("src_ip"),
                                dst_ip=fl.get("dst_ip"),
                                explanation=(
                                    f"Flow {fl.get('src_ip')} -> {fl.get('dst_ip')} transferred "
                                    f"{tbytes} bytes (>= {min_bytes} threshold)."
                                ),
                                evidence_refs=[f"flow:{fl.get('id')}"] if fl.get("id") else [],
                            )
                        )

            elif cat == "ioc_match":
                if not ioc_set:
                    continue
                for fl in flows:
                    src = str(fl.get("src_ip") or "").strip().lower()
                    dst = str(fl.get("dst_ip") or "").strip().lower()
                    matched_ioc = src if src in ioc_set else (dst if dst in ioc_set else None)
                    if matched_ioc:
                        hits.append(
                            RuleEvaluationHit(
                                match_uid=str(uuid.uuid4()),
                                rule_uid=uid,
                                rule_name=name,
                                rule_version=ver,
                                severity=sev,
                                confidence=0.88,
                                flow_id=fl.get("id"),
                                src_ip=fl.get("src_ip"),
                                dst_ip=fl.get("dst_ip"),
                                explanation=(
                                    f"Endpoint '{matched_ioc}' matched cached Threat Intel IOC."
                                ),
                                evidence_refs=[f"ioc:{matched_ioc}", f"flow:{fl.get('id')}"],
                            )
                        )

            elif cat == "recurring_activity":
                bucket_sec = max(10, int(conds.get("bucket_sec", 60)))
                req_buckets = max(2, int(thresh))
                for src, items in by_src_all.items():
                    buckets = {int(_as_epoch(x.get("first_seen")) // bucket_sec) for x in items}
                    if len(buckets) >= req_buckets:
                        rep = items[0]
                        hits.append(
                            RuleEvaluationHit(
                                match_uid=str(uuid.uuid4()),
                                rule_uid=uid,
                                rule_name=name,
                                rule_version=ver,
                                severity=sev,
                                confidence=0.70,
                                flow_id=rep.get("id"),
                                src_ip=src,
                                dst_ip=rep.get("dst_ip"),
                                explanation=(
                                    f"Source {src} recurred across {len(buckets)} distinct "
                                    f"{bucket_sec}s time windows (threshold={req_buckets})."
                                ),
                                evidence_refs=[
                                    f"flow:{x.get('id')}" for x in items[:5] if x.get("id")
                                ],
                            )
                        )

        return hits
