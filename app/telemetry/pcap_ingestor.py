"""Streaming offline PCAP/PCAPNG validator and metadata-only packet ingestor."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path
from threading import Event

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapNgReader, PcapReader

from app.config.logging_config import get_logger
from app.core.exceptions import TelemetryError, WorkerCancelledError
from app.telemetry.capture_authorization import CaptureAuthorizationPolicy
from app.telemetry.flow_extractor import BidirectionalFlowExtractor
from app.telemetry.models import PacketMetadata, PcapImportResult

logger = get_logger("telemetry.pcap_ingestor")

_PCAP_MAGICS: set[bytes] = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_SUPPORTED_EXTENSIONS = {".pcap", ".pcapng"}
_DEFAULT_MAX_PCAP_BYTES = 2 * 1024 * 1024 * 1024
_DEFAULT_MAX_PACKETS = 5_000_000


def validate_capture_file(
    file_path: Path, *, max_file_bytes: int = _DEFAULT_MAX_PCAP_BYTES
) -> tuple[str, int]:
    """Validate extension, size limit, readability, and PCAP/PCAPNG magic header."""
    resolved = file_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        raise TelemetryError(f"Capture file not found: {resolved}")

    ext = resolved.suffix.lower()
    if ext not in _SUPPORTED_EXTENSIONS:
        raise TelemetryError(
            f"Unsupported capture format '{ext}'. Supported extensions: .pcap, .pcapng"
        )

    size_bytes = resolved.stat().st_size
    if size_bytes < 24:
        raise TelemetryError("Capture file is empty or truncated (smaller than 24-byte header).")
    if max_file_bytes > 0 and size_bytes > max_file_bytes:
        raise TelemetryError(
            f"Capture file '{resolved.name}' exceeds {max_file_bytes} byte safety limit."
        )

    with resolved.open("rb") as handle:
        magic = handle.read(4)

    if magic in _PCAP_MAGICS:
        return "pcap", size_bytes
    if magic == _PCAPNG_MAGIC:
        return "pcapng", size_bytes

    raise TelemetryError(
        f"Invalid PCAP/PCAPNG magic header ({magic.hex()}) in file '{resolved.name}'."
    )


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 digest incrementally without loading the whole file into memory."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_packet_metadata(packet) -> PacketMetadata | None:
    """Extract L3/L4 header metadata only; payload bytes are strictly ignored."""
    ts = float(getattr(packet, "time", 0.0))
    wire_len = int(getattr(packet, "wirelen", None) or len(packet))

    if packet.haslayer(IP):
        ip_layer = packet.getlayer(IP)
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        proto_num = int(ip_layer.proto)
    elif packet.haslayer(IPv6):
        ip6_layer = packet.getlayer(IPv6)
        src_ip = str(ip6_layer.src)
        dst_ip = str(ip6_layer.dst)
        proto_num = int(ip6_layer.nh)
    else:
        return None

    if packet.haslayer(TCP):
        tcp = packet.getlayer(TCP)
        return PacketMetadata(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            protocol="TCP",
            length=wire_len,
            tcp_flags_mask=int(tcp.flags),
        )
    if packet.haslayer(UDP):
        udp = packet.getlayer(UDP)
        return PacketMetadata(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
            protocol="UDP",
            length=wire_len,
            tcp_flags_mask=None,
        )
    if packet.haslayer(ICMP):
        return PacketMetadata(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=None,
            dst_port=None,
            protocol="ICMP",
            length=wire_len,
            tcp_flags_mask=None,
        )

    proto_name = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(
        proto_num, f"IP_{proto_num}"
    )
    return PacketMetadata(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=None,
        dst_port=None,
        protocol=proto_name,
        length=wire_len,
        tcp_flags_mask=None,
    )


class PcapIngestor:
    """Incrementally parses local PCAP/PCAPNG files into bidirectional flows."""

    def __init__(
        self,
        *,
        idle_timeout_sec: float = 60.0,
        active_timeout_sec: float = 300.0,
        max_active_flows: int = 50_000,
        max_completed_flows: int = 250_000,
        max_file_bytes: int = _DEFAULT_MAX_PCAP_BYTES,
        max_packets: int = _DEFAULT_MAX_PACKETS,
        bucket_width_sec: float = 1.0,
    ) -> None:
        self.idle_timeout_sec = idle_timeout_sec
        self.active_timeout_sec = active_timeout_sec
        self.max_active_flows = max_active_flows
        self.max_completed_flows = max_completed_flows
        self.max_file_bytes = max_file_bytes
        self.max_packets = max_packets
        self.bucket_width_sec = bucket_width_sec

    def ingest_file(
        self,
        file_path: Path | str,
        *,
        progress_callback: Callable[[int, int], None] | None = None,
        cancel_event: Event | None = None,
    ) -> PcapImportResult:
        """Stream a PCAP/PCAPNG file packet-by-packet and return aggregated flow results."""
        decision = CaptureAuthorizationPolicy.evaluate_offline_pcap()
        if not decision.allowed:
            raise TelemetryError(decision.reason)

        resolved = Path(file_path).expanduser().resolve()
        file_format, size_bytes = validate_capture_file(
            resolved, max_file_bytes=self.max_file_bytes
        )
        sha256_hash = compute_file_sha256(resolved)

        extractor = BidirectionalFlowExtractor(
            idle_timeout_sec=self.idle_timeout_sec,
            active_timeout_sec=self.active_timeout_sec,
            max_active_flows=self.max_active_flows,
            max_completed_flows=self.max_completed_flows,
            bucket_width_sec=self.bucket_width_sec,
        )

        packets_total = 0
        packets_valid = 0
        packets_malformed = 0
        total_bytes = 0

        reader_cls = PcapNgReader if file_format == "pcapng" else PcapReader
        try:
            with resolved.open("rb") as raw_stream, reader_cls(raw_stream) as reader:
                for packet in reader:
                    if cancel_event is not None and cancel_event.is_set():
                        raise WorkerCancelledError("PCAP ingestion cancelled by user.")

                    packets_total += 1
                    if self.max_packets > 0 and packets_total > self.max_packets:
                        raise TelemetryError(
                            f"Capture '{resolved.name}' exceeded "
                            f"{self.max_packets} packet safety limit."
                        )
                    try:
                        meta = _extract_packet_metadata(packet)
                        if meta is None:
                            packets_malformed += 1
                        else:
                            packets_valid += 1
                            total_bytes += meta.length
                            extractor.process_packet(meta)
                    except Exception as pkt_exc:
                        packets_malformed += 1
                        logger.debug(
                            "Skipped malformed packet #%d in %s: %s",
                            packets_total,
                            resolved.name,
                            pkt_exc,
                        )

                    if progress_callback is not None and (packets_total % 250 == 0):
                        try:
                            pos = raw_stream.tell()
                            pct = min(99, max(1, int((pos / size_bytes) * 100)))
                        except OSError:
                            pct = 50
                        progress_callback(packets_total, pct)
        except WorkerCancelledError:
            raise
        except Exception as exc:
            raise TelemetryError(f"Failed while reading capture '{resolved.name}': {exc}") from exc

        flows = extractor.flush_all()
        buckets = extractor.get_telemetry_buckets()
        if progress_callback is not None:
            progress_callback(packets_total, 100)

        logger.info(
            "Ingested %s (%s): %d packets (%d valid, %d malformed/non-IP), %d flows extracted",
            resolved.name,
            file_format,
            packets_total,
            packets_valid,
            packets_malformed,
            len(flows),
        )
        return PcapImportResult(
            file_name=resolved.name,
            file_path=str(resolved),
            file_format=file_format,
            file_size_bytes=size_bytes,
            sha256_hash=sha256_hash,
            packets_total=packets_total,
            packets_valid=packets_valid,
            packets_malformed=packets_malformed,
            total_bytes=total_bytes,
            flows=flows,
            telemetry_buckets=buckets,
        )
