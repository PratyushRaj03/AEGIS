"""Incremental bidirectional network flow extractor with timeout & memory bounds."""

from __future__ import annotations

import heapq
import math
from dataclasses import dataclass, field

from app.core.exceptions import TelemetryError
from app.telemetry.models import FlowRecord, PacketMetadata, TimeBucketMetric

_TCP_FLAG_BITS: tuple[tuple[int, str], ...] = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)

FlowKey = tuple[tuple[str, int], tuple[str, int], str]


@dataclass(slots=True)
class _RunningStats:
    """O(1) memory Welford running statistics accumulator."""

    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    minimum: float | None = None
    maximum: float | None = None

    def update(self, value: float) -> None:
        self.count += 1
        if self.minimum is None or value < self.minimum:
            self.minimum = value
        if self.maximum is None or value > self.maximum:
            self.maximum = value
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2

    def finalize(self) -> tuple[float | None, float | None, float | None, float | None]:
        if self.count == 0:
            return None, None, None, None
        variance = self.m2 / self.count if self.count > 0 else 0.0
        std = math.sqrt(max(0.0, variance))
        return (
            round(self.minimum, 6) if self.minimum is not None else None,
            round(self.maximum, 6) if self.maximum is not None else None,
            round(self.mean, 6),
            round(std, 6),
        )


@dataclass(slots=True)
class _ActiveFlow:
    """Mutable accumulator for an in-flight bidirectional flow."""

    fwd_ip: str
    bwd_ip: str
    fwd_port: int | None
    bwd_port: int | None
    protocol: str
    first_seen: float
    last_seen: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    pkt_stats: _RunningStats = field(default_factory=_RunningStats)
    iat_stats: _RunningStats = field(default_factory=_RunningStats)
    tcp_flag_counts: dict[str, int] = field(default_factory=dict)

    def add_packet(self, pkt: PacketMetadata) -> None:
        if pkt.timestamp >= self.last_seen and (self.fwd_packets + self.bwd_packets) > 0:
            self.iat_stats.update(pkt.timestamp - self.last_seen)
        if pkt.timestamp > self.last_seen:
            self.last_seen = pkt.timestamp
        if pkt.timestamp < self.first_seen:
            self.first_seen = pkt.timestamp

        is_forward = pkt.src_ip == self.fwd_ip and pkt.src_port == self.fwd_port
        if is_forward:
            self.fwd_packets += 1
            self.fwd_bytes += pkt.length
        else:
            self.bwd_packets += 1
            self.bwd_bytes += pkt.length

        self.pkt_stats.update(float(pkt.length))

        if self.protocol == "TCP" and pkt.tcp_flags_mask is not None:
            for bit, name in _TCP_FLAG_BITS:
                if pkt.tcp_flags_mask & bit:
                    self.tcp_flag_counts[name] = self.tcp_flag_counts.get(name, 0) + 1

    def to_record(self) -> FlowRecord:
        duration = max(0.0, round(self.last_seen - self.first_seen, 6))
        pkt_min, pkt_max, pkt_mean, pkt_std = self.pkt_stats.finalize()
        iat_min, iat_max, iat_mean, iat_std = self.iat_stats.finalize()
        flags_summary: str | None = None
        if self.protocol == "TCP" and self.tcp_flag_counts:
            flags_summary = ",".join(
                f"{name}:{count}" for name, count in sorted(self.tcp_flag_counts.items())
            )
        return FlowRecord(
            src_ip=self.fwd_ip,
            dst_ip=self.bwd_ip,
            src_port=self.fwd_port,
            dst_port=self.bwd_port,
            protocol=self.protocol,
            first_seen=round(self.first_seen, 6),
            last_seen=round(self.last_seen, 6),
            duration_sec=duration,
            fwd_packets=self.fwd_packets,
            bwd_packets=self.bwd_packets,
            fwd_bytes=self.fwd_bytes,
            bwd_bytes=self.bwd_bytes,
            total_packets=self.fwd_packets + self.bwd_packets,
            total_bytes=self.fwd_bytes + self.bwd_bytes,
            tcp_flags=flags_summary,
            tcp_flags_counts=dict(self.tcp_flag_counts),
            pkt_size_min=pkt_min,
            pkt_size_max=pkt_max,
            pkt_size_mean=pkt_mean,
            pkt_size_std=pkt_std,
            iat_min=iat_min,
            iat_max=iat_max,
            iat_mean=iat_mean,
            iat_std=iat_std,
        )


def make_bidirectional_key(pkt: PacketMetadata) -> FlowKey:
    """Create a canonical undirected 5-tuple key so both directions map to one flow."""
    ep_a = (pkt.src_ip, pkt.src_port if pkt.src_port is not None else -1)
    ep_b = (pkt.dst_ip, pkt.dst_port if pkt.dst_port is not None else -1)
    if ep_a <= ep_b:
        return (ep_a, ep_b, pkt.protocol)
    return (ep_b, ep_a, pkt.protocol)


class BidirectionalFlowExtractor:
    """Streams PacketMetadata into bounded bidirectional FlowRecords and time buckets."""

    def __init__(
        self,
        *,
        idle_timeout_sec: float = 60.0,
        active_timeout_sec: float = 300.0,
        max_active_flows: int = 50_000,
        max_completed_flows: int = 250_000,
        max_buckets: int = 100_000,
        bucket_width_sec: float = 1.0,
    ) -> None:
        self.idle_timeout_sec = idle_timeout_sec
        self.active_timeout_sec = active_timeout_sec
        self.max_active_flows = max(1, int(max_active_flows))
        self.max_completed_flows = max(1, int(max_completed_flows))
        self.max_buckets = max(1, int(max_buckets))
        self.bucket_width_sec = max(0.1, bucket_width_sec)

        self._active_flows: dict[FlowKey, _ActiveFlow] = {}
        self._expiry_heap: list[tuple[float, FlowKey]] = []
        self._completed_flows: list[FlowRecord] = []
        self._buckets: dict[float, TimeBucketMetric] = {}
        self._packets_since_sweep = 0

    @property
    def active_flow_count(self) -> int:
        """Return number of currently tracked active flows."""
        return len(self._active_flows)

    @property
    def completed_flow_count(self) -> int:
        """Return number of flows already expired and finalized."""
        return len(self._completed_flows)

    def process_packet(self, pkt: PacketMetadata) -> list[FlowRecord]:
        """Update active flows and time buckets; emit newly expired flows if any."""
        emitted: list[FlowRecord] = []
        key = make_bidirectional_key(pkt)

        existing = self._active_flows.get(key)
        is_new_flow = False
        if existing is not None:
            idle_elapsed = pkt.timestamp - existing.last_seen
            active_elapsed = pkt.timestamp - existing.first_seen
            if idle_elapsed > self.idle_timeout_sec or active_elapsed > self.active_timeout_sec:
                emitted.append(existing.to_record())
                del self._active_flows[key]
                existing = None

        if existing is None:
            if len(self._active_flows) >= self.max_active_flows:
                emitted.extend(self._evict_oldest_flow())
            existing = _ActiveFlow(
                fwd_ip=pkt.src_ip,
                bwd_ip=pkt.dst_ip,
                fwd_port=pkt.src_port,
                bwd_port=pkt.dst_port,
                protocol=pkt.protocol,
                first_seen=pkt.timestamp,
                last_seen=pkt.timestamp,
            )
            self._active_flows[key] = existing
            is_new_flow = True

        existing.add_packet(pkt)
        heapq.heappush(self._expiry_heap, (existing.last_seen, key))
        if len(self._expiry_heap) > 4 * max(16, len(self._active_flows)):
            self._expiry_heap = [
                (flow.last_seen, k) for k, flow in self._active_flows.items()
            ]
            heapq.heapify(self._expiry_heap)
        self._record_bucket(pkt, is_new_flow=is_new_flow)

        self._packets_since_sweep += 1
        if self._packets_since_sweep >= 2000:
            self._packets_since_sweep = 0
            emitted.extend(self.expire_flows(pkt.timestamp))

        if emitted:
            if len(self._completed_flows) + len(emitted) > self.max_completed_flows:
                raise TelemetryError(
                    f"Completed flow limit ({self.max_completed_flows}) exceeded; "
                    "capture exceeds memory safety bound."
                )
            self._completed_flows.extend(emitted)
        return emitted

    def _record_bucket(self, pkt: PacketMetadata, *, is_new_flow: bool) -> None:
        width = self.bucket_width_sec
        bucket_epoch = math.floor(pkt.timestamp / width) * width
        bucket = self._buckets.get(bucket_epoch)
        if bucket is None:
            if len(self._buckets) >= self.max_buckets:
                raise TelemetryError(
                    f"Time bucket limit ({self.max_buckets}) exceeded; "
                    "timestamps span an unsafe range."
                )
            bucket = TimeBucketMetric(bucket_epoch=bucket_epoch, bucket_width_sec=width)
            self._buckets[bucket_epoch] = bucket
        bucket.packet_count += 1
        bucket.byte_count += pkt.length
        if is_new_flow:
            bucket.flow_count += 1
        if pkt.protocol == "TCP":
            bucket.tcp_count += 1
        elif pkt.protocol == "UDP":
            bucket.udp_count += 1
        else:
            bucket.other_count += 1

    def _evict_oldest_flow(self) -> list[FlowRecord]:
        while self._expiry_heap:
            ts, key = heapq.heappop(self._expiry_heap)
            flow = self._active_flows.get(key)
            if flow is not None and flow.last_seen == ts:
                self._active_flows.pop(key)
                return [flow.to_record()]
        if not self._active_flows:
            return []
        oldest_key = min(
            self._active_flows,
            key=lambda k: self._active_flows[k].last_seen,
        )
        evicted = self._active_flows.pop(oldest_key).to_record()
        return [evicted]

    def expire_flows(self, current_timestamp: float) -> list[FlowRecord]:
        """Expire flows exceeding idle or active timeouts relative to current_timestamp."""
        expired_keys = [
            key
            for key, flow in self._active_flows.items()
            if (current_timestamp - flow.last_seen) > self.idle_timeout_sec
            or (current_timestamp - flow.first_seen) > self.active_timeout_sec
        ]
        expired: list[FlowRecord] = []
        for key in expired_keys:
            flow = self._active_flows.pop(key)
            expired.append(flow.to_record())
        return expired

    def flush_all(self) -> list[FlowRecord]:
        """Finalize all remaining active flows at end of capture and return full flow list."""
        for key in list(self._active_flows.keys()):
            flow = self._active_flows.pop(key)
            if len(self._completed_flows) >= self.max_completed_flows:
                raise TelemetryError(
                    f"Completed flow limit ({self.max_completed_flows}) exceeded during flush."
                )
            self._completed_flows.append(flow.to_record())
        self._expiry_heap.clear()
        return list(self._completed_flows)

    def get_telemetry_buckets(self) -> list[TimeBucketMetric]:
        """Return ordered time-bucketed metrics."""
        return [self._buckets[k] for k in sorted(self._buckets)]
