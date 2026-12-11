"""Immutable metadata dataclasses for packet headers, flows, and time-series buckets."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class PacketMetadata:
    """Header-only packet metadata (payload bytes are never stored or exposed)."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    length: int
    tcp_flags_mask: int | None = None


@dataclass(slots=True)
class FlowRecord:
    """Completed bidirectional flow summary ready for persistence and schema mapping."""

    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    first_seen: float
    last_seen: float
    duration_sec: float
    fwd_packets: int
    bwd_packets: int
    fwd_bytes: int
    bwd_bytes: int
    total_packets: int
    total_bytes: int
    tcp_flags: str | None
    tcp_flags_counts: dict[str, int]
    pkt_size_min: float | None
    pkt_size_max: float | None
    pkt_size_mean: float | None
    pkt_size_std: float | None
    iat_min: float | None
    iat_max: float | None
    iat_mean: float | None
    iat_std: float | None

    def to_dict(self) -> dict[str, object]:
        """Serialize flow record to dictionary for DB persistence and feature mapping."""
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_sec": self.duration_sec,
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_bytes": self.bwd_bytes,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "tcp_flags": self.tcp_flags,
            "tcp_flags_counts": dict(self.tcp_flags_counts),
            "pkt_size_min": self.pkt_size_min,
            "pkt_size_max": self.pkt_size_max,
            "pkt_size_mean": self.pkt_size_mean,
            "pkt_size_std": self.pkt_size_std,
            "iat_min": self.iat_min,
            "iat_max": self.iat_max,
            "iat_mean": self.iat_mean,
            "iat_std": self.iat_std,
        }


@dataclass(slots=True)
class TimeBucketMetric:
    """Aggregated telemetry bucket for time-series charting."""

    bucket_epoch: float
    bucket_width_sec: float
    packet_count: int = 0
    byte_count: int = 0
    flow_count: int = 0
    tcp_count: int = 0
    udp_count: int = 0
    other_count: int = 0

    def to_dict(self) -> dict[str, float | int]:
        """Serialize bucket metrics for database insertion."""
        return {
            "bucket_epoch": self.bucket_epoch,
            "bucket_width_sec": self.bucket_width_sec,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "flow_count": self.flow_count,
            "tcp_count": self.tcp_count,
            "udp_count": self.udp_count,
            "other_count": self.other_count,
        }


@dataclass(slots=True)
class PcapImportResult:
    """Summary returned after streaming PCAP/PCAPNG ingestion."""

    file_name: str
    file_path: str
    file_format: str
    file_size_bytes: int
    sha256_hash: str
    packets_total: int
    packets_valid: int
    packets_malformed: int
    total_bytes: int
    flows: list[FlowRecord] = field(default_factory=list)
    telemetry_buckets: list[TimeBucketMetric] = field(default_factory=list)
