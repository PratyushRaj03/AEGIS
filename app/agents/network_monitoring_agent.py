"""Agent 1: Network Monitoring Agent consuming AEGIS telemetry flows and buckets."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from threading import Event
from typing import Any

import numpy as np

from app.agents.base import AgentDraftOutput, BaseSecurityAgent, ProgressCallback
from app.agents.llm_client import OllamaClient
from app.agents.schemas import AgentFinding, AgentInput, AgentMetadata, EvidenceItem
from app.core.exceptions import AgentError
from app.database.database import DatabaseManager


class NetworkMonitoringAgent(BaseSecurityAgent):
    """Analyzes persisted PCAP flows and telemetry buckets for anomalous network behavior."""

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
            agent_id="network_monitoring",
            name="Network Monitoring Agent",
            role="Telemetry & Flow Behavior Analyst",
            description=(
                "Inspects ingested bidirectional network flows and 1-second telemetry buckets "
                "from AEGIS SQLite telemetry storage to surface traffic spikes, port fan-out "
                "sweeps, asymmetric floods, and high-rate bursts without reading payloads."
            ),
            data_sources=("network_captures", "network_flows", "telemetry_events"),
            default_parameters={
                "capture_id": None,
                "flow_limit": 500,
                "high_bytes_threshold": 1_000_000,
                "high_packet_rate_threshold": 5_000.0,
                "scan_port_fanout_threshold": 8,
            },
        )

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:
        flow_limit = int(parameters.get("flow_limit", 500))
        if flow_limit < 1 or flow_limit > 5000:
            raise AgentError("flow_limit must be between 1 and 5000.")
        high_bytes = int(parameters.get("high_bytes_threshold", 1_000_000))
        if high_bytes < 1:
            raise AgentError("high_bytes_threshold must be positive.")
        high_pps = float(parameters.get("high_packet_rate_threshold", 5_000.0))
        if high_pps <= 0.0:
            raise AgentError("high_packet_rate_threshold must be > 0.")
        fanout = int(parameters.get("scan_port_fanout_threshold", 8))
        if fanout < 2:
            raise AgentError("scan_port_fanout_threshold must be >= 2.")

    @staticmethod
    def _format_epoch(epoch_val: float | None) -> str | None:
        if epoch_val is None:
            return None
        try:
            return datetime.fromtimestamp(float(epoch_val), tz=UTC).isoformat(timespec="seconds")
        except (OSError, OverflowError, ValueError, TypeError):
            return None

    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        params = agent_input.parameters
        capture_id = params.get("capture_id")
        if capture_id is not None:
            capture_id = int(capture_id)
        flow_limit = int(params.get("flow_limit", 500))
        high_bytes_thresh = int(params.get("high_bytes_threshold", 1_000_000))
        high_pps_thresh = float(params.get("high_packet_rate_threshold", 5_000.0))
        fanout_thresh = int(params.get("scan_port_fanout_threshold", 8))

        if progress_callback:
            progress_callback(25, "[Network Monitoring] Loading telemetry overview and flows...")

        overview = self._database.get_network_overview()
        flows = self._database.list_network_flows(capture_id=capture_id, limit=flow_limit)
        buckets = self._database.get_telemetry_buckets(capture_id=capture_id)
        self._check_cancelled(cancel_event)

        reasoning_steps = [
            f"Queried SQLite telemetry overview: {overview['capture_count']} capture(s), "
            f"{overview['total_flows']} total persisted flows.",
            f"Loaded {len(flows)} flow record(s) and {len(buckets)} telemetry bucket(s) "
            f"(scope: capture_id={capture_id if capture_id is not None else 'all'}).",
        ]

        if not flows:
            return AgentDraftOutput(
                summary=(
                    "No persisted network flows were found in local SQLite telemetry storage. "
                    "Import a local .pcap/.pcapng capture in Network Monitor before running "
                    "network behavior analysis."
                ),
                findings=[],
                evidence=[],
                reasoning_steps=reasoning_steps,
                metrics={
                    "capture_count": overview["capture_count"],
                    "flows_inspected": 0,
                    "buckets_inspected": len(buckets),
                },
                warnings=["No PCAP flows available; returned honest empty telemetry assessment."],
            )

        findings: list[AgentFinding] = []
        evidence: list[EvidenceItem] = []

        high_volume_flows: list[Any] = []
        high_rate_flows: list[tuple[Any, float]] = []
        unidirectional_floods: list[Any] = []
        src_ports_by_ip: dict[str, set[int]] = defaultdict(set)
        src_flow_ids: dict[str, list[int]] = defaultdict(list)

        for flow in flows:
            self._check_cancelled(cancel_event)
            if flow.total_bytes >= high_bytes_thresh:
                high_volume_flows.append(flow)
            if flow.duration_sec > 0.0:
                pps = flow.total_packets / flow.duration_sec
                if pps >= high_pps_thresh:
                    high_rate_flows.append((flow, pps))
            if flow.fwd_packets >= 25 and flow.bwd_packets == 0 and flow.total_bytes >= 4096:
                unidirectional_floods.append(flow)
            if flow.dst_port is not None:
                src_ports_by_ip[flow.src_ip].add(int(flow.dst_port))
                src_flow_ids[flow.src_ip].append(flow.id)

        if progress_callback:
            progress_callback(55, "[Network Monitoring] Evaluating flow & fan-out heuristics...")

        # 1. Port fan-out detection (single source probing many destination ports)
        for src_ip, ports in sorted(
            src_ports_by_ip.items(), key=lambda kv: len(kv[1]), reverse=True
        ):
            if len(ports) >= fanout_thresh:
                sample_ids = src_flow_ids[src_ip][:10]
                ev_id = f"ev_net_fanout_{len(evidence) + 1}"
                sorted_ports = sorted(ports)
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        source_type="network_flow_group",
                        source_id=src_ip,
                        summary=(
                            f"Source {src_ip} contacted {len(ports)} distinct ports "
                            f"(sample: {sorted_ports[:8]}) across "
                            f"{len(src_flow_ids[src_ip])} flow(s)."
                        ),
                        details={
                            "src_ip": src_ip,
                            "distinct_dst_ports": len(ports),
                            "sample_ports": sorted_ports[:20],
                            "sample_flow_ids": sample_ids,
                        },
                    )
                )
                findings.append(
                    AgentFinding(
                        finding_id=f"net_fanout_{len(findings) + 1}",
                        title=f"Multi-Port Fan-Out Activity from {src_ip}",
                        severity="high" if len(ports) >= fanout_thresh * 2 else "medium",
                        confidence=min(0.92, 0.62 + min(len(ports), 30) * 0.01),
                        category="port_scan_pattern",
                        description=(
                            f"Source IP {src_ip} initiated connections targeting {len(ports)} "
                            f"distinct destination ports, exceeding threshold {fanout_thresh}."
                        ),
                        reasoning=(
                            "Aggregated distinct destination ports per source IP across imported "
                            f"flows; observed {len(ports)} ports across {sample_ids[:5]}."
                        ),
                        evidence_refs=[ev_id],
                        recommended_next_step=(
                            "Verify whether source host is an authorized scanner or admin server."
                        ),
                        metadata={"entity_ip": src_ip, "distinct_ports": len(ports)},
                    )
                )

        # 2. High-volume byte transfer anomaly
        for flow in sorted(high_volume_flows, key=lambda f: f.total_bytes, reverse=True)[:5]:
            ev_id = f"ev_flow_{flow.id}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    source_type="network_flow",
                    source_id=flow.id,
                    timestamp=self._format_epoch(flow.first_seen),
                    summary=(
                        f"Flow #{flow.id} ({flow.src_ip}:{flow.src_port} -> "
                        f"{flow.dst_ip}:{flow.dst_port}, {flow.protocol}) transferred "
                        f"{flow.total_bytes:,} bytes over {flow.total_packets:,} packets."
                    ),
                    details={
                        "flow_id": flow.id,
                        "capture_id": flow.capture_id,
                        "src_ip": flow.src_ip,
                        "dst_ip": flow.dst_ip,
                        "protocol": flow.protocol,
                        "total_bytes": flow.total_bytes,
                        "fwd_bytes": flow.fwd_bytes,
                        "bwd_bytes": flow.bwd_bytes,
                    },
                )
            )
            findings.append(
                AgentFinding(
                    finding_id=f"net_vol_{flow.id}",
                    title=f"High-Volume Flow #{flow.id}: {flow.src_ip} -> {flow.dst_ip}",
                    severity="medium",
                    confidence=0.72,
                    category="high_volume_transfer",
                    description=(
                        f"Bidirectional {flow.protocol} flow #{flow.id} moved {flow.total_bytes:,} "
                        f"bytes (>= {high_bytes_thresh:,} B threshold)."
                    ),
                    reasoning=(
                        f"Forward={flow.fwd_bytes:,} B / Reverse={flow.bwd_bytes:,} B across "
                        f"{flow.duration_sec:.2f}s duration."
                    ),
                    evidence_refs=[ev_id],
                    recommended_next_step=(
                        "Correlate endpoints with ML predictions and Threat Intelligence."
                    ),
                    metadata={"flow_id": flow.id, "entity_ip": flow.dst_ip},
                )
            )

        # 3. High packet rate microbursts
        for flow, pps in sorted(high_rate_flows, key=lambda pair: pair[1], reverse=True)[:5]:
            ev_id = f"ev_rate_flow_{flow.id}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    source_type="network_flow",
                    source_id=flow.id,
                    timestamp=self._format_epoch(flow.first_seen),
                    summary=(
                        f"Flow #{flow.id} ({flow.src_ip} -> {flow.dst_ip}:{flow.dst_port}) "
                        f"sustained {pps:,.1f} packets/sec over {flow.duration_sec:.4f}s."
                    ),
                    details={
                        "flow_id": flow.id,
                        "packets_per_sec": round(pps, 2),
                        "total_packets": flow.total_packets,
                        "duration_sec": flow.duration_sec,
                    },
                )
            )
            findings.append(
                AgentFinding(
                    finding_id=f"net_pps_{flow.id}",
                    title=f"High Packet-Rate Burst on Flow #{flow.id}",
                    severity="high" if pps >= high_pps_thresh * 3 else "medium",
                    confidence=0.78,
                    category="packet_rate_burst",
                    description=(
                        f"Flow #{flow.id} ({flow.protocol}) exhibited {pps:,.1f} pkt/s "
                        f"(threshold: {high_pps_thresh:,.1f} pkt/s)."
                    ),
                    reasoning=(
                        f"Observed {flow.total_packets} packets within {flow.duration_sec:.4f}s "
                        f"({flow.src_ip} -> {flow.dst_ip})."
                    ),
                    evidence_refs=[ev_id],
                    recommended_next_step="Check for volumetric flood or automated burst activity.",
                    metadata={"flow_id": flow.id, "entity_ip": flow.src_ip},
                )
            )

        # 4. Unidirectional flood / non-responsive target pattern
        for flow in unidirectional_floods[:5]:
            ev_id = f"ev_uni_flow_{flow.id}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    source_type="network_flow",
                    source_id=flow.id,
                    timestamp=self._format_epoch(flow.first_seen),
                    summary=(
                        f"Asymmetric flow #{flow.id}: {flow.fwd_packets} forward packets "
                        f"({flow.fwd_bytes:,} B) vs 0 reverse packets from {flow.dst_ip}."
                    ),
                    details={
                        "flow_id": flow.id,
                        "src_ip": flow.src_ip,
                        "dst_ip": flow.dst_ip,
                        "dst_port": flow.dst_port,
                        "fwd_packets": flow.fwd_packets,
                        "bwd_packets": flow.bwd_packets,
                    },
                )
            )
            findings.append(
                AgentFinding(
                    finding_id=f"net_uni_{flow.id}",
                    title=f"Unidirectional Outbound Burst on Flow #{flow.id}",
                    severity="medium",
                    confidence=0.70,
                    category="asymmetric_flood",
                    description=(
                        f"Flow #{flow.id} sent {flow.fwd_packets} packets ({flow.total_bytes:,} B) "
                        f"from {flow.src_ip} to {flow.dst_ip} with 0 reverse response packets."
                    ),
                    reasoning=(
                        "Strict zero-response asymmetry across >=25 forward packets may indicate "
                        "UDP flood, spoofed probing, or blocked egress."
                    ),
                    evidence_refs=[ev_id],
                    recommended_next_step=(
                        "Inspect destination reachability and egress firewall logs."
                    ),
                    metadata={"flow_id": flow.id, "entity_ip": flow.src_ip},
                )
            )

        # 5. Telemetry bucket statistical spikes (when sufficient baseline buckets exist)
        bucket_spikes = 0
        if len(buckets) >= 5:
            pkt_arr = np.array([float(b.packet_count) for b in buckets], dtype=float)
            mean_pkt = float(pkt_arr.mean())
            std_pkt = float(pkt_arr.std())
            if std_pkt > 0.0:
                cutoff = mean_pkt + 3.0 * std_pkt
                for bucket in buckets:
                    if float(bucket.packet_count) > cutoff and bucket_spikes < 3:
                        bucket_spikes += 1
                        ev_id = f"ev_bucket_{bucket.id}"
                        evidence.append(
                            EvidenceItem(
                                evidence_id=ev_id,
                                source_type="telemetry_bucket",
                                source_id=bucket.id,
                                timestamp=bucket.bucket_label,
                                summary=(
                                    f"Telemetry bucket {bucket.bucket_label} recorded "
                                    f"{bucket.packet_count:,} packets ({bucket.byte_count:,} B), "
                                    f"exceeding baseline mean+3sigma ({cutoff:.1f})."
                                ),
                                details={
                                    "bucket_id": bucket.id,
                                    "packet_count": bucket.packet_count,
                                    "byte_count": bucket.byte_count,
                                    "cutoff_3sigma": round(cutoff, 2),
                                },
                            )
                        )
                        findings.append(
                            AgentFinding(
                                finding_id=f"net_spike_{bucket.id}",
                                title=f"Time-Series Traffic Spike at {bucket.bucket_label}",
                                severity="low",
                                confidence=0.68,
                                category="traffic_volume_spike",
                                description=(
                                    f"Bucket {bucket.bucket_label} reached {bucket.packet_count:,} "
                                    f"packets vs mean {mean_pkt:.1f} (+/- {std_pkt:.1f})."
                                ),
                                reasoning=(
                                    "Exceeded 3-sigma packet-count threshold computed over local "
                                    f"{len(buckets)} telemetry buckets."
                                ),
                                evidence_refs=[ev_id],
                                metadata={"bucket_id": bucket.id},
                            )
                        )

        protocols: dict[str, int] = defaultdict(int)
        for flow in flows:
            protocols[str(flow.protocol)] += 1

        reasoning_steps.extend(
            [
                f"Evaluated thresholds: bytes>={high_bytes_thresh:,}, pps>={high_pps_thresh:,.1f}, "
                f"port_fanout>={fanout_thresh}.",
                f"Detected {len(findings)} finding(s) across {len(evidence)} evidence item(s).",
            ]
        )

        summary = (
            f"Inspected {len(flows)} flow(s) across {overview['capture_count']} capture(s) "
            f"({sum(f.total_bytes for f in flows):,} bytes analyzed). "
            f"Surfaced {len(findings)} network behavior finding(s)."
        )
        return AgentDraftOutput(
            summary=summary,
            findings=findings,
            evidence=evidence,
            reasoning_steps=reasoning_steps,
            metrics={
                "capture_count": overview["capture_count"],
                "flows_inspected": len(flows),
                "buckets_inspected": len(buckets),
                "total_bytes_inspected": int(sum(f.total_bytes for f in flows)),
                "protocol_breakdown": dict(protocols),
                "findings_total": len(findings),
            },
        )
