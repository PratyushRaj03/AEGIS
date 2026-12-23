"""Authorized live telemetry monitoring with bounded backpressure and safe BPF validation."""

from __future__ import annotations

import contextlib
import ctypes.util
import os
import queue
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Any

from app.config.logging_config import get_logger
from app.core.exceptions import TelemetryError
from app.telemetry.capture_authorization import CaptureAuthorizationPolicy
from app.telemetry.flow_extractor import BidirectionalFlowExtractor
from app.telemetry.models import FlowRecord, PacketMetadata
from app.telemetry.pcap_ingestor import _extract_packet_metadata, validate_capture_file

logger = get_logger("telemetry.live_monitor")

_SAFE_BPF_RE = re.compile(r"^[A-Za-z0-9\s.:/()=<>!\-_]*$")

_VIRTUAL_KEYWORDS = (
    "wan miniport",
    "wi-fi direct",
    "virtual",
    "bluetooth",
    "vmware",
    "vbox",
    "virtualbox",
    "hyper-v",
    "teredo",
    "isatap",
    "kernel debug",
    "qos packet",
    "filter driver",
)
_PHYSICAL_KEYWORDS = (
    "wi-fi",
    "wifi",
    "wireless",
    "wlan",
    "ethernet",
    "realtek",
    "intel(r)",
    "killer",
    "broadcom",
    "gigabit",
    "ax2",
    "pci",
    "usb gbe",
)


@dataclass(frozen=True, slots=True)
class NetworkInterfaceInfo:
    """Structured descriptor pairing a human-readable adapter label with raw Npcap device ID."""

    device_id: str
    name: str
    description: str
    adapter_kind: str  # "physical", "loopback", "virtual", "replay"
    ipv4: str = ""
    display_label: str = ""


@dataclass(frozen=True, slots=True)
class LiveMonitorCapabilities:
    """Honest runtime probe of packet-capture drivers, Windows service, and local interfaces."""

    npcap_available: bool
    driver_summary: str
    interfaces: tuple[str, ...]
    promiscuous_allowed: bool = False
    automatic_capture_allowed: bool = False
    npcap_service_state: str = "unknown"
    wpcap_dll_path: str = ""
    scapy_use_pcap: bool = False
    interface_details: tuple[NetworkInterfaceInfo, ...] = ()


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


def _find_wpcap_dll() -> str:
    """Locate wpcap.dll via ctypes or standard Windows Npcap installation directory."""
    wpcap_path = str(ctypes.util.find_library("wpcap") or "")
    npcap_dll = Path("C:/Windows/System32/Npcap/wpcap.dll")
    if not wpcap_path and npcap_dll.exists():
        wpcap_path = str(npcap_dll)
    return wpcap_path


def _has_active_routable_ip(ipv4: str) -> bool:
    """Return True when an adapter has a non-empty, non-APIPA, non-loopback IPv4."""
    ip = (ipv4 or "").strip()
    return bool(ip and not ip.startswith("169.254.") and not ip.startswith("127."))


def _sort_adapters(details: list[NetworkInterfaceInfo]) -> list[NetworkInterfaceInfo]:
    """Order adapters: active physical NIC -> inactive physical -> loopback -> virtual -> replay."""
    kind_rank = {"physical": 0, "loopback": 1, "virtual": 2, "replay": 3}

    def _key(d: NetworkInterfaceInfo) -> tuple[int, int, int, str]:
        rank = kind_rank.get(d.adapter_kind, 9)
        active_penalty = (
            0
            if (d.adapter_kind == "physical" and _has_active_routable_ip(d.ipv4))
            else (1 if d.ipv4 else 2)
        )
        ip_presence = 0 if d.ipv4 else 1
        return (rank, active_penalty, ip_presence, d.display_label)

    return sorted(details, key=_key)


def _query_windows_npcap_service() -> str:
    """Query the Windows Npcap kernel driver service state without admin elevation."""
    if os.name != "nt":
        return "not_windows"
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(
            ["sc.exe", "query", "npcap"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
            creationflags=flags,
        )
        out = (res.stdout or "") + "\n" + (res.stderr or "")
        if "RUNNING" in out:
            return "RUNNING"
        if "STOPPED" in out:
            return "STOPPED"
        if "1060" in out or "does not exist" in out.lower():
            return "NOT_INSTALLED"
        return f"EXIT_{res.returncode}"
    except Exception as exc:
        logger.debug("sc.exe query npcap probe failed cleanly: %s", exc)
        return "UNKNOWN"


def _classify_adapter(name: str, desc: str, dev_id: str) -> str:
    combined = f"{name} {desc} {dev_id}".lower()
    if "loopback" in combined:
        return "loopback"
    if any(k in combined for k in _VIRTUAL_KEYWORDS):
        return "virtual"
    if any(k in combined for k in _PHYSICAL_KEYWORDS):
        return "physical"
    return "virtual"


def _init_scapy_pcap_backend() -> tuple[bool, list[NetworkInterfaceInfo]]:
    """Initialize Scapy Windows libpcap backend safely and build structured interface list."""
    # Importing scapy.arch initializes Windows Npcap/WinPcap provider state cleanly.
    import scapy.arch  # noqa: F401
    from scapy.config import conf as scapy_conf
    from scapy.interfaces import get_if_list, ifaces

    if getattr(scapy_conf, "use_pcap", False):
        try:
            ifaces.reload()
        except Exception as exc:
            logger.debug("Scapy ifaces.reload() notice: %s", exc)

    details: list[NetworkInterfaceInfo] = []
    seen_devs: set[str] = set()
    try:
        for dev_key, iface_obj in list(ifaces.items()):
            dev_id = str(getattr(iface_obj, "network_name", None) or dev_key or "").strip()
            if not dev_id or dev_id in seen_devs:
                continue
            seen_devs.add(dev_id)
            name = str(getattr(iface_obj, "name", "") or dev_id).strip()
            desc = str(getattr(iface_obj, "description", "") or name).strip()
            ipv4 = str(getattr(iface_obj, "ip", "") or "").strip()
            kind = _classify_adapter(name, desc, dev_id)
            ip_suffix = f" [{ipv4}]" if ipv4 else ""
            if kind == "physical":
                prefix = (
                    "Wi-Fi"
                    if ("wi-fi" in name.lower() or "wireless" in desc.lower())
                    else "Ethernet"
                )
                label = f"{prefix} — {desc or name}{ip_suffix}"
            elif kind == "loopback":
                label = f"Loopback — {desc or name}{ip_suffix}"
            else:
                label = f"Virtual — {desc or name}{ip_suffix}"
            details.append(
                NetworkInterfaceInfo(
                    device_id=dev_id,
                    name=name,
                    description=desc,
                    adapter_kind=kind,
                    ipv4=ipv4,
                    display_label=label,
                )
            )
    except Exception as exc:
        logger.debug("Structured interface enumeration degraded: %s", exc)

    if not details:
        try:
            for raw_name in get_if_list():
                dev_id = str(raw_name).strip()
                if dev_id and dev_id not in seen_devs:
                    seen_devs.add(dev_id)
                    kind = _classify_adapter(dev_id, dev_id, dev_id)
                    details.append(
                        NetworkInterfaceInfo(
                            device_id=dev_id,
                            name=dev_id,
                            description=dev_id,
                            adapter_kind=kind,
                            display_label=dev_id,
                        )
                    )
        except Exception as exc:
            logger.debug("Fallback get_if_list() degraded: %s", exc)

    return bool(getattr(scapy_conf, "use_pcap", False)), _sort_adapters(details)


def probe_live_monitor_capabilities() -> LiveMonitorCapabilities:
    """Probe Npcap DLL, Windows service state, Scapy backend, and network adapters honestly."""
    wpcap_path = _find_wpcap_dll()

    svc_state = _query_windows_npcap_service()
    scapy_use_pcap = False
    details: list[NetworkInterfaceInfo] = []
    try:
        scapy_use_pcap, details = _init_scapy_pcap_backend()
    except Exception as exc:
        logger.warning("Scapy libpcap probe failed cleanly: %s", exc)

    dll_found = bool(wpcap_path)
    svc_blocking = svc_state in {"STOPPED", "NOT_INSTALLED"}
    # Live NIC sniffing requires BOTH libpcap/wpcap DLL, Scapy use_pcap, and non-stopped service.
    npcap_ok = bool(dll_found and scapy_use_pcap and not svc_blocking)

    if npcap_ok:
        driver_msg = (
            f"Npcap/libpcap active (service={svc_state}, dll={Path(wpcap_path).name}, "
            f"{len(details)} adapter(s)). Explicit non-promiscuous authorization required."
        )
    elif dll_found and svc_state == "STOPPED":
        driver_msg = (
            "Npcap DLL exists but the 'npcap' Windows kernel service is STOPPED. "
            "Start the npcap service or use controlled PCAP/loopback replay."
        )
    elif dll_found and not scapy_use_pcap:
        driver_msg = (
            "wpcap.dll detected but Scapy could not initialize libpcap backend; "
            "live NIC capture unavailable (controlled replay supported)."
        )
    else:
        driver_msg = (
            "Npcap/libpcap not installed on this host; live wire sniffing unavailable "
            "(controlled PCAP/loopback replay mode supported offline)."
        )

    if not details:
        details = [
            NetworkInterfaceInfo(
                device_id="loopback-replay",
                name="loopback-replay",
                description="Controlled Offline Replay Stream",
                adapter_kind="replay",
                ipv4="127.0.0.1",
                display_label="Offline Replay — Controlled Local Stream [127.0.0.1]",
            )
        ]

    iface_ids = tuple(d.device_id for d in details)
    logger.debug(
        "Npcap probe complete: npcap_ok=%s svc=%s scapy_use_pcap=%s adapters=%d",
        npcap_ok,
        svc_state,
        scapy_use_pcap,
        len(iface_ids),
    )
    return LiveMonitorCapabilities(
        npcap_available=npcap_ok,
        driver_summary=driver_msg,
        interfaces=iface_ids,
        promiscuous_allowed=CaptureAuthorizationPolicy.ALLOW_DEFAULT_PROMISCUOUS,
        automatic_capture_allowed=CaptureAuthorizationPolicy.ALLOW_AUTOMATIC_CAPTURE,
        npcap_service_state=svc_state,
        wpcap_dll_path=wpcap_path,
        scapy_use_pcap=scapy_use_pcap,
        interface_details=tuple(details),
    )


class LiveMonitorSession:
    """Thread-safe bounded-queue capture or controlled replay session with verified lifecycle."""

    VALID_STATES = frozenset(
        {"idle", "initialized", "starting", "running", "paused", "stopping", "stopped", "failed"}
    )

    def __init__(
        self,
        *,
        session_uid: str,
        interface_name: str,
        interface_label: str = "",
        capture_filter: str = "",
        mode: str = "pcap_replay",
        replay_pcap_path: Path | None = None,
        queue_maxsize: int = 512,
        packet_delay_sec: float = 0.0,
        on_flows: Callable[[list[FlowRecord]], None] | None = None,
        on_stats: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.session_uid = session_uid
        self.interface_name = interface_name.strip()
        self.interface_label = interface_label.strip() or self.interface_name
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
        self._sniffer_started_event = Event()
        self._lock = Lock()
        self._status = "initialized"
        self._pause_mode = "none"
        self._worker_status = "initialized"
        self._error_message: str | None = None
        self._started_at_iso: str = datetime.now(UTC).isoformat(timespec="seconds")
        self._stopped_at_iso: str | None = None
        self._packets_received = 0
        self._packets_dropped = 0
        self._packets_paused_ignored = 0
        self._flows_emitted = 0
        self._drop_warned = False
        self._producer_thread: Thread | None = None
        self._consumer_thread: Thread | None = None
        self._sniffer: Any = None

    @property
    def status(self) -> str:
        with self._lock:
            return self._status

    def snapshot_stats(self) -> dict[str, Any]:
        """Return thread-safe snapshot of session counters, state, and queue depth."""
        with self._lock:
            return {
                "session_uid": self.session_uid,
                "interface_name": self.interface_name,
                "interface_label": self.interface_label,
                "capture_filter": self.capture_filter,
                "mode": self.mode,
                "status": self._status,
                "pause_mode": self._pause_mode,
                "worker_status": self._worker_status,
                "packets_received": self._packets_received,
                "packets_dropped": self._packets_dropped,
                "packets_paused_ignored": self._packets_paused_ignored,
                "flows_emitted": self._flows_emitted,
                "queue_size": self._packet_queue.qsize(),
                "queue_maxsize": self.queue_maxsize,
                "error_message": self._error_message,
                "started_at": self._started_at_iso,
                "stopped_at": self._stopped_at_iso,
            }

    def start(self) -> None:
        """Transition STARTING -> RUNNING cleanly only after device open succeeds."""
        with self._lock:
            if self._status in {"starting", "running", "paused"}:
                raise TelemetryError("Capture session is already active or starting.")
            self._status = "starting"
            self._worker_status = "opening_backend"
            self._error_message = None
        self._emit_stats()

        if self.mode == "npcap_live":
            caps = probe_live_monitor_capabilities()
            if not caps.npcap_available:
                msg = caps.driver_summary
                self._mark_failed(msg)
                raise TelemetryError(msg)
            if self.interface_name == "loopback-replay" or (
                caps.interfaces and self.interface_name not in caps.interfaces
            ):
                msg = (
                    f"Selected interface '{self.interface_label}' is not a valid Npcap capture "
                    "device. Refresh interfaces and choose an active adapter."
                )
                self._mark_failed(msg)
                raise TelemetryError(msg)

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
            with self._lock:
                if self._status == "starting":
                    self._status = "running"
                    self._worker_status = "replaying"
            self._emit_stats()

        logger.info(
            "Monitor started: session=%s mode=%s iface=%s filter=%r status=%s",
            self.session_uid[:8],
            self.mode,
            self.interface_name,
            self.capture_filter,
            self.status,
        )

    def pause(self) -> None:
        """Pause packet delivery/ingestion without tearing down the capture handle."""
        with self._lock:
            if self._status != "running":
                return
            self._pause_event.set()
            self._status = "paused"
            self._pause_mode = (
                "packet_delivery_paused" if self.mode == "npcap_live" else "replay_paused"
            )
            self._worker_status = "paused"
        logger.info("Monitor paused (%s): session=%s", self._pause_mode, self.session_uid[:8])
        self._emit_stats()

    def resume(self) -> None:
        """Resume the same paused capture session without spawning a duplicate worker."""
        with self._lock:
            if self._status != "paused":
                return
            self._pause_event.clear()
            self._status = "running"
            self._pause_mode = "none"
            self._worker_status = "capturing" if self.mode == "npcap_live" else "replaying"
        logger.info("Monitor resumed: session=%s", self.session_uid[:8])
        self._emit_stats()

    def stop(self, timeout_sec: float = 3.0) -> dict[str, Any]:
        """Idempotently transition -> STOPPING -> STOPPED, release handles, and drain flows."""
        with self._lock:
            if self._status in {"stopped", "failed"}:
                return self.snapshot_stats()
            prior = self._status
            self._status = "stopping"
            self._pause_mode = "none"
            self._worker_status = "stopping"
        self._emit_stats()

        self._stop_event.set()
        self._pause_event.clear()
        if self._sniffer is not None:
            try:
                if getattr(self._sniffer, "running", False):
                    self._sniffer.stop()
            except Exception as exc:
                logger.debug("AsyncSniffer stop notice (prior=%s): %s", prior, exc)

        if self._producer_thread is not None and self._producer_thread.is_alive():
            self._producer_thread.join(timeout=timeout_sec)
        if self._consumer_thread is not None and self._consumer_thread.is_alive():
            self._consumer_thread.join(timeout=timeout_sec)

        with self._lock:
            if self._status != "failed":
                self._status = "stopped"
                self._worker_status = "stopped"
                if self._stopped_at_iso is None:
                    self._stopped_at_iso = datetime.now(UTC).isoformat(timespec="seconds")
        stats = self.snapshot_stats()
        self._emit_stats()
        logger.info(
            "Monitor stopped: session=%s pkts=%d dropped=%d flows=%d",
            self.session_uid[:8],
            stats["packets_received"],
            stats["packets_dropped"],
            stats["flows_emitted"],
        )
        return stats

    def enqueue_packet(self, meta: PacketMetadata) -> bool:
        """Attempt non-blocking enqueue; increment drop counter if bounded queue is full."""
        with self._lock:
            self._packets_received += 1
        try:
            self._packet_queue.put_nowait(meta)
            return True
        except queue.Full:
            warn_now = False
            with self._lock:
                self._packets_dropped += 1
                if not self._drop_warned:
                    self._drop_warned = True
                    warn_now = True
            if warn_now:
                logger.warning(
                    "Capture queue saturated (maxsize=%d); dropping overflow packets.",
                    self.queue_maxsize,
                )
            return False

    def _mark_failed(self, message: str) -> None:
        self._stop_event.set()
        self._pause_event.clear()
        with self._lock:
            self._status = "failed"
            self._worker_status = "failed"
            self._error_message = message
            if self._stopped_at_iso is None:
                self._stopped_at_iso = datetime.now(UTC).isoformat(timespec="seconds")
        logger.error("Monitor failed (session=%s): %s", self.session_uid[:8], message)
        self._emit_stats()

    def _emit_stats(self) -> None:
        if self._on_stats is not None:
            try:
                self._on_stats(self.snapshot_stats())
            except Exception as exc:
                logger.debug("Monitor stats callback error: %s", exc)

    def _start_scapy_sniffer(self) -> None:
        from scapy.sendrecv import AsyncSniffer

        self._sniffer_started_event.clear()

        def _on_started() -> None:
            self._sniffer_started_event.set()

        def _handle_pkt(pkt: Any) -> None:
            if self._stop_event.is_set():
                return
            if self._pause_event.is_set():
                with self._lock:
                    self._packets_paused_ignored += 1
                return
            try:
                meta = _extract_packet_metadata(pkt)
                if meta is not None:
                    self.enqueue_packet(meta)
            except Exception as exc:
                logger.debug("Packet metadata parse skipped safely: %s", exc)

        try:
            self._sniffer = AsyncSniffer(
                iface=self.interface_name,
                filter=self.capture_filter or None,
                promisc=False,
                store=False,
                prn=_handle_pkt,
                started_callback=_on_started,
            )
            self._sniffer.start()
            # Wait briefly for libpcap handle initialization inside AsyncSniffer worker thread.
            deadline = time.monotonic() + 2.5
            while not self._sniffer_started_event.is_set() and time.monotonic() < deadline:
                if getattr(self._sniffer, "exception", None) is not None:
                    raise RuntimeError(str(self._sniffer.exception))
                sn_thread = getattr(self._sniffer, "thread", None)
                if sn_thread is not None and not sn_thread.is_alive():
                    exc_val = getattr(self._sniffer, "exception", None)
                    raise RuntimeError(
                        str(
                            exc_val or "Capture worker terminated immediately while opening device."
                        )
                    )
                time.sleep(0.03)

            if getattr(self._sniffer, "exception", None) is not None:
                raise RuntimeError(str(self._sniffer.exception))
            if not (
                self._sniffer_started_event.is_set() or getattr(self._sniffer, "running", False)
            ):
                raise RuntimeError(
                    f"Timed out opening interface '{self.interface_label}' with Npcap."
                )

            with self._lock:
                self._status = "running"
                self._worker_status = "capturing"
            self._emit_stats()
        except Exception as exc:
            err_msg = f"Unable to open Npcap capture on '{self.interface_label}': {exc}"
            self._mark_failed(err_msg)
            if self._sniffer is not None:
                with contextlib.suppress(Exception):
                    self._sniffer.stop()
            if self._consumer_thread is not None and self._consumer_thread.is_alive():
                self._consumer_thread.join(timeout=1.5)
            raise TelemetryError(err_msg) from exc

    def _run_replay_producer(self) -> None:
        try:
            if self.replay_pcap_path is not None:
                from scapy.utils import PcapNgReader, PcapReader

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
            self._mark_failed(str(exc))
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
            if self.mode == "npcap_live" and self._sniffer is not None:
                sn_exc = getattr(self._sniffer, "exception", None)
                if sn_exc is not None:
                    self._mark_failed(f"Live capture backend aborted: {sn_exc}")
                    break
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
            if time.monotonic() - last_stats_emit >= 0.25:
                self._emit_stats()
                last_stats_emit = time.monotonic()

        remaining = extractor.flush_all()
        if remaining:
            pending_batch.extend(remaining)
        if pending_batch:
            self._flush_flows(pending_batch)

        with self._lock:
            if self._status not in {"failed", "stopping"}:
                self._status = "stopped"
                self._worker_status = "stopped"
                if self._stopped_at_iso is None:
                    self._stopped_at_iso = datetime.now(UTC).isoformat(timespec="seconds")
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
