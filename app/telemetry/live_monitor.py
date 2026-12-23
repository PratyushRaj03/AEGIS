"""Authorized live telemetry monitoring with bounded backpressure and safe BPF validation."""

from __future__ import annotations

import ctypes.util
import queue
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Any

from scapy.config import conf as scapy_conf
from scapy.interfaces import get_if_list
from scapy.utils import PcapNgReader, PcapReader

from app.config.logging_config import get_logger
from app.core.exceptions import TelemetryError
from app.telemetry.capture_authorization import CaptureAuthorizationPolicy
from app.telemetry.flow_extractor import BidirectionalFlowExtractor
from app.telemetry.models import FlowRecord, PacketMetadata
from app.telemetry.pcap_ingestor import _extract_packet_metadata, validate_capture_file

logger = get_logger("telemetry.live_monitor")

_SAFE_BPF_RE = re.compile(r"^[A-Za-z0-9\s.:/()=<>!&|\-_]*$")


@dataclass(frozen=True, slots=True)
class LiveMonitorCapabilities:
    """Honest runtime probe of packet-capture drivers and local interfaces."""

    npcap_available: bool
    driver_summary: str
    interfaces: tuple[str, ...]
    promiscuous_allowed: bool = False
    automatic_capture_allowed: bool = False


def validate_capture_filter(capture_filter: str) -> str:
    """Validate optional BPF capture filter syntax strictly without shell metacharacters."""
    cleaned = (capture_filter or "").strip()
    if len(cleaned) > 256:
        raise TelemetryError("Capture filter exceeds maximum length of 256 characters.")
    if not _SAFE_BPF_RE.fullmatch(cleaned):
        raise TelemetryError(
            "Capture filter contains disallowed characters. "
            "Only standard BPF tokens (host, port, tcp, udp, icmp, net, and/or/not) are allowed."
        )
    if cleaned:
        first_token = cleaned.split()[0].lstrip("(").lower()
        allowed_prefixes = {
            "tcp",
            "udp",
            "icmp",
            "icmp6",
            "ip",
            "ip6",
            "arp",
            "host",
            "net",
            "port",
            "portrange",
            "src",
            "dst",
            "not",
            "vlan",
        }
        if first_token not in allowed_prefixes:
            raise TelemetryError(
                f"Unsupported BPF filter keyword '{first_token}'. "
                f"Expected one of: {', '.join(sorted(allowed_prefixes))}."
            )
    return cleaned


def probe_live_monitor_capabilities() -> LiveMonitorCapabilities:
    """Probe Npcap/libpcap availability and local network interface names safely."""
    npcap_ok = bool(getattr(scapy_conf, "use_pcap", False))
    if not npcap_ok:
        wpcap_path = ctypes.util.find_library("wpcap")
        npcap_dll = Path("C:/Windows/System32/Npcap/wpcap.dll")
        npcap_ok = bool(wpcap_path or npcap_dll.exists())

    ifaces: list[str] = []
    try:
        for iface in get_if_list():
            name = str(iface).strip()
            if name and name not in ifaces:
                ifaces.append(name)
    except Exception as exc:
        logger.debug("Interface enumeration degraded cleanly: %s", exc)

    if npcap_ok:
        driver_msg = (
            "Npcap/libpcap driver detected (explicit non-promiscuous authorization required)."
        )
    else:
        driver_msg = (
            "Npcap/libpcap not installed on this host; live wire sniffing unavailable "
            "(controlled PCAP/loopback replay mode supported offline)."
        )
    return LiveMonitorCapabilities(
        npcap_available=npcap_ok,
        driver_summary=driver_msg,
        interfaces=tuple(ifaces) if ifaces else ("loopback-replay",),
        promiscuous_allowed=CaptureAuthorizationPolicy.ALLOW_DEFAULT_PROMISCUOUS,
        automatic_capture_allowed=CaptureAuthorizationPolicy.ALLOW_AUTOMATIC_CAPTURE,
    )


class LiveMonitorSession:
    """Thread-safe bounded-queue capture or controlled replay session with pause/resume/stop."""

    def __init__(
        self,
        *,
        session_uid: str,
        interface_name: str,
        capture_filter: str = "",
        mode: str = "pcap_replay",
        replay_pcap_path: Path | None = None,
        queue_maxsize: int = 512,
        packet_delay_sec: float = 0.0,
        on_flows: Callable[[list[FlowRecord]], None] | None = None,
        on_stats: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.session_uid = session_uid
        self.interface_name = interface_name
        self.capture_filter = validate_capture_filter(capture_filter)
        self.mode = mode
        self.replay_pcap_path = replay_pcap_path
        self.queue_maxsize = max(16, int(queue_maxsize))
        self.packet_delay_sec = max(0.0, min(0.25, float(packet_delay_sec)))
        self._on_flows = on_flows
        self._on_stats = on_stats

        self._packet_queue: queue.Queue[PacketMetadata] = queue.Queue(maxsize=self.queue_maxsize)
        self._stop_event = Event()
        self._pause_event = Event()
        self._lock = Lock()
        self._status = "initialized"
        self._error_message: str | None = None
        self._packets_received = 0
        self._packets_dropped = 0
        self._flows_emitted = 0
        self._producer_thread: Thread | None = None
        self._consumer_thread: Thread | None = None
        self._sniffer = None

    @property
    def status(self) -> str:
        with self._lock:
            return self._status

    def snapshot_stats(self) -> dict[str, Any]:
        """Return thread-safe snapshot of session counters and queue utilization."""
        with self._lock:
            return {
                "session_uid": self.session_uid,
                "interface_name": self.interface_name,
                "capture_filter": self.capture_filter,
                "mode": self.mode,
                "status": self._status,
                "packets_received": self._packets_received,
                "packets_dropped": self._packets_dropped,
                "flows_emitted": self._flows_emitted,
                "queue_size": self._packet_queue.qsize(),
                "queue_maxsize": self.queue_maxsize,
                "error_message": self._error_message,
            }

    def start(self) -> None:
        """Start producer/consumer monitoring loop without blocking the caller."""
        with self._lock:
            if self._status in {"running", "paused"}:
                return
            self._status = "running"

        if self.mode == "npcap_live":
            caps = probe_live_monitor_capabilities()
            if not caps.npcap_available:
                with self._lock:
                    self._status = "failed"
                    self._error_message = (
                        "Npcap/libpcap is not available on this Windows host. "
                        "Use controlled PCAP replay mode or install Npcap."
                    )
                raise TelemetryError(self._error_message)

        self._consumer_thread = Thread(
            target=self._run_consumer, name=f"aegis-mon-c-{self.session_uid[:8]}", daemon=True
        )
        self._consumer_thread.start()

        if self.mode == "npcap_live":
            self._start_scapy_sniffer()
        else:
            self._producer_thread = Thread(
                target=self._run_replay_producer,
                name=f"aegis-mon-p-{self.session_uid[:8]}",
                daemon=True,
            )
            self._producer_thread.start()

    def pause(self) -> None:
        """Pause packet emission while keeping queue and session intact."""
        self._pause_event.set()
        with self._lock:
            if self._status == "running":
                self._status = "paused"
        self._emit_stats()

    def resume(self) -> None:
        """Resume paused monitoring."""
        self._pause_event.clear()
        with self._lock:
            if self._status == "paused":
                self._status = "running"
        self._emit_stats()

    def stop(self, timeout_sec: float = 3.0) -> dict[str, Any]:
        """Stop capture/replay gracefully and flush buffered flows."""
        self._stop_event.set()
        self._pause_event.clear()
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception as exc:
                logger.debug("AsyncSniffer stop notice: %s", exc)
        if self._producer_thread is not None and self._producer_thread.is_alive():
            self._producer_thread.join(timeout=timeout_sec)
        if self._consumer_thread is not None and self._consumer_thread.is_alive():
            self._consumer_thread.join(timeout=timeout_sec)
        with self._lock:
            if self._status not in {"failed"}:
                self._status = "stopped"
        stats = self.snapshot_stats()
        self._emit_stats()
        return stats

    def enqueue_packet(self, meta: PacketMetadata) -> bool:
        """Attempt non-blocking enqueue; increment drop counter if queue is saturated."""
        with self._lock:
            self._packets_received += 1
        try:
            self._packet_queue.put_nowait(meta)
            return True
        except queue.Full:
            with self._lock:
                self._packets_dropped += 1
            return False

    def _emit_stats(self) -> None:
        if self._on_stats is not None:
            try:
                self._on_stats(self.snapshot_stats())
            except Exception as exc:
                logger.debug("Monitor stats callback error: %s", exc)

    def _start_scapy_sniffer(self) -> None:
        from scapy.sendrecv import AsyncSniffer

        def _handle_pkt(pkt) -> None:
            if self._stop_event.is_set() or self._pause_event.is_set():
                return
            meta = _extract_packet_metadata(pkt)
            if meta is not None:
                self.enqueue_packet(meta)

        try:
            self._sniffer = AsyncSniffer(
                iface=self.interface_name,
                filter=self.capture_filter or None,
                promisc=False,
                store=False,
                prn=_handle_pkt,
            )
            self._sniffer.start()
        except Exception as exc:
            with self._lock:
                self._status = "failed"
                self._error_message = f"Live capture failed to start: {exc}"
            self._stop_event.set()
            raise TelemetryError(self._error_message) from exc

    def _run_replay_producer(self) -> None:
        try:
            if self.replay_pcap_path is not None:
                fmt, _ = validate_capture_file(self.replay_pcap_path)
                reader_cls = PcapNgReader if fmt == "pcapng" else PcapReader
                with reader_cls(str(self.replay_pcap_path)) as reader:
                    for pkt in reader:
                        if self._stop_event.is_set():
                            break
                        while self._pause_event.is_set() and not self._stop_event.is_set():
                            time.sleep(0.05)
                        if self._stop_event.is_set():
                            break
                        meta = _extract_packet_metadata(pkt)
                        if meta is not None and self._matches_simple_filter(meta):
                            self.enqueue_packet(meta)
                        if self.packet_delay_sec > 0:
                            time.sleep(self.packet_delay_sec)
            else:
                # Controlled loopback telemetry fixture stream (no raw socket sniff required)
                base_ts = time.time()
                sample_packets = [
                    PacketMetadata(
                        base_ts + i * 0.05,
                        "127.0.0.1",
                        "127.0.0.1",
                        51000 + (i % 4),
                        443,
                        "TCP",
                        96,
                        0x18 if i % 2 else 0x02,
                    )
                    for i in range(24)
                ]
                for meta in sample_packets:
                    if self._stop_event.is_set():
                        break
                    while self._pause_event.is_set() and not self._stop_event.is_set():
                        time.sleep(0.05)
                    if self._stop_event.is_set():
                        break
                    if self._matches_simple_filter(meta):
                        self.enqueue_packet(meta)
                    if self.packet_delay_sec > 0:
                        time.sleep(self.packet_delay_sec)
        except Exception as exc:
            with self._lock:
                self._status = "failed"
                self._error_message = str(exc)
        finally:
            self._stop_event.set()

    def _matches_simple_filter(self, meta: PacketMetadata) -> bool:
        if not self.capture_filter:
            return True
        tokens = self.capture_filter.lower().split()
        if tokens == ["tcp"]:
            return meta.protocol.upper() == "TCP"
        if tokens == ["udp"]:
            return meta.protocol.upper() == "UDP"
        if tokens == ["icmp"]:
            return meta.protocol.upper() == "ICMP"
        if len(tokens) == 2 and tokens[0] == "port":
            try:
                p = int(tokens[1])
                return meta.src_port == p or meta.dst_port == p
            except ValueError:
                return True
        if len(tokens) == 2 and tokens[0] == "host":
            return meta.src_ip == tokens[1] or meta.dst_ip == tokens[1]
        return True

    def _run_consumer(self) -> None:
        extractor = BidirectionalFlowExtractor()
        pending_batch: list[FlowRecord] = []
        last_stats_emit = time.monotonic()

        while not self._stop_event.is_set() or not self._packet_queue.empty():
            try:
                meta = self._packet_queue.get(timeout=0.1)
                expired = extractor.process_packet(meta)
                if expired:
                    pending_batch.extend(expired)
                if len(pending_batch) >= 25:
                    self._flush_flows(pending_batch)
                    pending_batch = []
            except queue.Empty:
                if pending_batch:
                    self._flush_flows(pending_batch)
                    pending_batch = []
            if time.monotonic() - last_stats_emit >= 0.4:
                self._emit_stats()
                last_stats_emit = time.monotonic()

        # Drain extractor on clean stop
        remaining = extractor.flush_all()
        if remaining:
            pending_batch.extend(remaining)
        if pending_batch:
            self._flush_flows(pending_batch)
        with self._lock:
            if self._status == "running":
                self._status = "stopped"
        self._emit_stats()

    def _flush_flows(self, flows: list[FlowRecord]) -> None:
        if not flows:
            return
        with self._lock:
            self._flows_emitted += len(flows)
        if self._on_flows is not None:
            try:
                self._on_flows(flows)
            except Exception as exc:
                logger.warning("Monitor flow callback failed: %s", exc)
