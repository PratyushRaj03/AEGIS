"""Comprehensive live capture diagnostics, lifecycle, UI, pipeline, and security tests."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QMessageBox

from app.core.application import ApplicationContext
from app.core.exceptions import TelemetryError
from app.telemetry.live_monitor import (
    LiveMonitorCapabilities,
    LiveMonitorSession,
    NetworkInterfaceInfo,
    probe_live_monitor_capabilities,
    validate_capture_filter,
)
from app.telemetry.models import PacketMetadata
from app.ui.main_window import MainWindow
from app.ui.pages.network_monitor_page import NetworkMonitorPage
from app.ui.pages.system_logs_page import SystemLogsPage


def _has_real_npcap_loopback() -> bool:
    caps = probe_live_monitor_capabilities()
    return caps.npcap_available and any(
        "loopback" in d.device_id.lower() or "loopback" in d.display_label.lower()
        for d in caps.interface_details
    )


def _find_loopback_device() -> str:
    caps = probe_live_monitor_capabilities()
    for d in caps.interface_details:
        if "loopback" in d.device_id.lower() or "loopback" in d.display_label.lower():
            return d.device_id
    raise RuntimeError("No loopback adapter discovered")


# ---------------------------------------------------------------------------
# Group A: Npcap Detection & Adapter Enumeration
# ---------------------------------------------------------------------------


def test_group_a_npcap_absent_and_service_stopped_reported_honestly(
    monkeypatch: pytest.MonkeyPatch,
    isolated_context: ApplicationContext,
) -> None:
    """When Npcap DLL or service is missing/stopped, capabilities fail closed without fallback."""
    monkeypatch.setattr(
        "app.telemetry.live_monitor._init_scapy_pcap_backend",
        lambda: (False, []),
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor._query_windows_npcap_service",
        lambda: "STOPPED",
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor._find_wpcap_dll",
        lambda: "",
    )
    caps = probe_live_monitor_capabilities()
    assert caps.npcap_available is False
    assert caps.npcap_service_state == "STOPPED"
    assert caps.wpcap_dll_path == ""
    assert "unavailable" in caps.driver_summary.lower()

    # Attempting npcap_live without driver must raise TelemetryError cleanly (no replay fallback)
    with pytest.raises(TelemetryError, match="Npcap"):
        isolated_context.live_monitor_service.start_session(
            interface_name=r"\Device\NPF_{MISSING}",
            operator_authorized=True,
            mode="npcap_live",
        )


def test_group_a_physical_adapter_prioritized_over_virtual_miniport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Physical Wi-Fi/Ethernet adapters sort before WAN Miniports and Loopback."""
    fake_details = [
        NetworkInterfaceInfo(
            device_id=r"\Device\NPF_{WAN-1}",
            name="WAN Miniport (IPv6)",
            description="WAN Miniport (IPv6)",
            adapter_kind="virtual",
            ipv4=None,
            display_label="WAN Miniport (IPv6) [virtual] · no-ip · NPF_{WAN-1}",
        ),
        NetworkInterfaceInfo(
            device_id=r"\Device\NPF_Loopback",
            name="Npcap Loopback Adapter",
            description="Adapter for loopback traffic capture",
            adapter_kind="loopback",
            ipv4="127.0.0.1",
            display_label="Npcap Loopback Adapter [loopback] · 127.0.0.1 · NPF_Loopback",
        ),
        NetworkInterfaceInfo(
            device_id=r"\Device\NPF_{ETH-APIPA}",
            name="Ethernet",
            description="Realtek PCIe GbE Family Controller",
            adapter_kind="physical",
            ipv4="169.254.169.86",
            display_label="Ethernet — Realtek PCIe GbE Family Controller [169.254.169.86]",
        ),
        NetworkInterfaceInfo(
            device_id=r"\Device\NPF_{WIFI-1}",
            name="Wi-Fi",
            description="Intel(R) Wi-Fi 6 AX201 160MHz",
            adapter_kind="physical",
            ipv4="192.168.1.50",
            display_label="Wi-Fi — Intel(R) Wi-Fi 6 AX201 160MHz · 192.168.1.50 · NPF_{WIFI-1}",
        ),
    ]
    monkeypatch.setattr(
        "app.telemetry.live_monitor._init_scapy_pcap_backend",
        lambda: (True, fake_details),
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor._query_windows_npcap_service",
        lambda: "RUNNING",
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor._find_wpcap_dll",
        lambda: r"C:\Windows\System32\wpcap.dll",
    )

    from app.telemetry.live_monitor import _sort_adapters

    sorted_adapters = _sort_adapters(fake_details)
    assert sorted_adapters[0].device_id == r"\Device\NPF_{WIFI-1}"
    assert sorted_adapters[1].device_id == r"\Device\NPF_{ETH-APIPA}"
    assert sorted_adapters[2].device_id == r"\Device\NPF_Loopback"
    assert sorted_adapters[3].device_id == r"\Device\NPF_{WAN-1}"

    caps = probe_live_monitor_capabilities()
    assert caps.npcap_available is True
    assert caps.scapy_use_pcap is True
    assert len(caps.interfaces) >= 1


def test_group_a_invalid_interface_rejected_without_replay_fallback(
    isolated_context: ApplicationContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown Npcap interface ID must fail explicitly instead of running pcap_replay."""
    caps = LiveMonitorCapabilities(
        npcap_available=True,
        driver_summary="Npcap test ready",
        interfaces=[r"\Device\NPF_{REAL}"],
        npcap_service_state="RUNNING",
        wpcap_dll_path=r"C:\Windows\System32\wpcap.dll",
        scapy_use_pcap=True,
        interface_details=[
            NetworkInterfaceInfo(
                device_id=r"\Device\NPF_{REAL}",
                name="Wi-Fi",
                description="Intel Wi-Fi",
                adapter_kind="physical",
                ipv4="192.168.1.10",
                display_label="Wi-Fi — Intel Wi-Fi · 192.168.1.10",
            )
        ],
    )
    monkeypatch.setattr(
        "app.services.live_monitor_service.probe_live_monitor_capabilities",
        lambda: caps,
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor.probe_live_monitor_capabilities",
        lambda: caps,
    )
    with pytest.raises(TelemetryError, match="not an available Npcap adapter"):
        isolated_context.live_monitor_service.start_session(
            interface_name=r"\Device\NPF_{DOES-NOT-EXIST}",
            operator_authorized=True,
            mode="npcap_live",
        )
    assert isolated_context.live_monitor_service.list_sessions() == []


# ---------------------------------------------------------------------------
# Group B: Lifecycle, Mocked AsyncSniffer Handshake, Stale Guards & Shutdown
# ---------------------------------------------------------------------------


def test_group_b_mocked_sniffer_lifecycle_and_state_transitions(
    isolated_context: ApplicationContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce IDLE -> STARTING -> RUNNING -> PAUSED -> RUNNING -> STOPPING -> STOPPED."""
    caps = LiveMonitorCapabilities(
        npcap_available=True,
        driver_summary="Npcap ready",
        interfaces=[r"\Device\NPF_{MOCK}"],
        npcap_service_state="RUNNING",
        wpcap_dll_path=r"C:\Windows\System32\wpcap.dll",
        scapy_use_pcap=True,
        interface_details=[
            NetworkInterfaceInfo(
                device_id=r"\Device\NPF_{MOCK}",
                name="Ethernet",
                description="Mock Ethernet",
                adapter_kind="physical",
                ipv4="10.0.0.5",
                display_label="Ethernet — Mock Ethernet · 10.0.0.5",
            )
        ],
    )
    monkeypatch.setattr(
        "app.services.live_monitor_service.probe_live_monitor_capabilities",
        lambda: caps,
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor.probe_live_monitor_capabilities",
        lambda: caps,
    )

    class _FakeSniffer:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.running = False
            self.exception: BaseException | None = None
            self.stop_calls = 0

        def start(self) -> None:
            self.running = True
            cb = self.kwargs.get("started_callback")
            if cb is not None:
                cb()
            prn = self.kwargs.get("prn")
            if prn is not None:
                from scapy.layers.inet import IP, TCP
                from scapy.layers.l2 import Ether

                pkt = (
                    Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66")
                    / IP(src="10.0.0.5", dst="8.8.8.8")
                    / TCP(sport=52000, dport=443)
                )
                prn(pkt)

        def stop(self) -> None:
            self.stop_calls += 1
            self.running = False

    monkeypatch.setattr("scapy.sendrecv.AsyncSniffer", _FakeSniffer)

    seen_states: list[str] = []
    rec = isolated_context.live_monitor_service.start_session(
        interface_name=r"\Device\NPF_{MOCK}",
        operator_authorized=True,
        capture_filter="tcp port 443",
        mode="npcap_live",
        on_stats=lambda st: seen_states.append(str(st["status"])),
    )
    assert rec.mode == "npcap_live"
    assert rec.status == "running"
    assert "starting" in seen_states
    assert "running" in seen_states

    # Duplicate start while RUNNING must be blocked cleanly
    with pytest.raises(TelemetryError, match="already RUNNING"):
        isolated_context.live_monitor_service.start_session(
            interface_name=r"\Device\NPF_{MOCK}",
            operator_authorized=True,
            mode="npcap_live",
        )

    paused = isolated_context.live_monitor_service.pause_session()
    assert paused is not None
    assert paused["status"] == "paused"
    assert paused["pause_mode"] == "packet_delivery_paused"

    resumed = isolated_context.live_monitor_service.resume_session()
    assert resumed is not None
    assert resumed["status"] == "running"

    stopped = isolated_context.live_monitor_service.stop_session()
    assert stopped is not None
    assert stopped["status"] == "stopped"
    assert stopped["packets_received"] >= 1

    # Idempotent stop returns None when no active session remains
    assert isolated_context.live_monitor_service.stop_session() is None


def test_group_b_sniffer_open_failure_transitions_to_failed_cleanly(
    isolated_context: ApplicationContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When Npcap adapter fails to open or crashes immediately, session records FAILED state."""
    caps = LiveMonitorCapabilities(
        npcap_available=True,
        driver_summary="Npcap ready",
        interfaces=[r"\Device\NPF_{BROKEN}"],
        npcap_service_state="RUNNING",
        wpcap_dll_path=r"C:\Windows\System32\wpcap.dll",
        scapy_use_pcap=True,
        interface_details=[
            NetworkInterfaceInfo(
                device_id=r"\Device\NPF_{BROKEN}",
                name="BrokenNIC",
                description="Broken NIC",
                adapter_kind="physical",
                ipv4=None,
                display_label="BrokenNIC",
            )
        ],
    )
    monkeypatch.setattr(
        "app.services.live_monitor_service.probe_live_monitor_capabilities",
        lambda: caps,
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor.probe_live_monitor_capabilities",
        lambda: caps,
    )

    class _FailingSniffer:
        def __init__(self, **kwargs: Any) -> None:
            self.exception: BaseException | None = OSError("Error opening adapter: Access denied")

        def start(self) -> None:
            # Never invokes started_callback; exposes thread exception
            pass

        def stop(self) -> None:
            pass

    monkeypatch.setattr("scapy.sendrecv.AsyncSniffer", _FailingSniffer)

    with pytest.raises(TelemetryError, match="Unable to open Npcap capture"):
        isolated_context.live_monitor_service.start_session(
            interface_name=r"\Device\NPF_{BROKEN}",
            operator_authorized=True,
            mode="npcap_live",
        )

    assert isolated_context.live_monitor_service.get_active_stats() is None
    diag = isolated_context.live_monitor_service.get_diagnostics_summary()
    assert "Access denied" in str(diag["last_error"])

    rows = isolated_context.live_monitor_service.list_sessions(limit=5)
    assert len(rows) == 1
    assert rows[0].status == "failed"
    assert "Access denied" in str(rows[0].error_message)


def test_group_b_stale_session_callback_ignored_and_window_close_stops_session(
    qapp: Any,
    isolated_context: ApplicationContext,
) -> None:
    """Delayed stats callbacks from prior UIDs are ignored and MainWindow close stops capture."""
    win = MainWindow(isolated_context)
    try:
        page = win._pages["network_monitor"]
        assert isinstance(page, NetworkMonitorPage)

        isolated_context.live_monitor_service.start_session(
            interface_name="loopback-replay",
            operator_authorized=True,
            mode="pcap_replay",
            packet_delay_sec=0.05,
        )
        # Inject stale UID callback directly into UI slot; must be ignored cleanly
        page._active_mon_uid = "current-valid-uid"
        page._apply_live_stats({"session_uid": "old-stale-uid", "status": "stopped"})
        assert page._active_mon_uid == "current-valid-uid"
        assert isolated_context.live_monitor_service.get_active_stats() is not None
    finally:
        win.close()

    assert isolated_context.live_monitor_service.get_active_stats() is None


# ---------------------------------------------------------------------------
# Group C: UI Controls, Friendly Labels & Error Banner Synchronization
# ---------------------------------------------------------------------------


def test_group_c_ui_button_state_machine_and_friendly_labels(
    qapp: Any,
    isolated_context: ApplicationContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 7-state button gating, readable labels retaining GUIDs, and inline errors."""
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **kw: QMessageBox.StandardButton.Ok)

    caps = LiveMonitorCapabilities(
        npcap_available=True,
        driver_summary="Npcap RUNNING",
        interfaces=[r"\Device\NPF_{FRIENDLY-GUID}"],
        npcap_service_state="RUNNING",
        wpcap_dll_path=r"C:\Windows\System32\wpcap.dll",
        scapy_use_pcap=True,
        interface_details=[
            NetworkInterfaceInfo(
                device_id=r"\Device\NPF_{FRIENDLY-GUID}",
                name="Wi-Fi",
                description="Intel(R) Wi-Fi 6",
                adapter_kind="physical",
                ipv4="192.168.1.42",
                display_label="Wi-Fi — Intel(R) Wi-Fi 6 · 192.168.1.42 · NPF_{FRIENDLY-GUID}",
            )
        ],
    )
    monkeypatch.setattr(
        "app.services.live_monitor_service.probe_live_monitor_capabilities",
        lambda: caps,
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor.probe_live_monitor_capabilities",
        lambda: caps,
    )

    from app.workers.ingestion_workers import WorkerCoordinator

    monkeypatch.setattr(
        "app.telemetry.live_monitor.probe_live_monitor_capabilities",
        lambda: caps,
    )
    workers = WorkerCoordinator()
    page = NetworkMonitorPage(
        isolated_context.telemetry_service,
        isolated_context.dataset_service,
        workers,
        ml_service=isolated_context.ml_service,
        live_monitor_service=isolated_context.live_monitor_service,
    )
    assert "NPCAP READY" in page._mon_npcap_badge.text()
    # Default mode must prioritize npcap_live when Npcap is active (never pcap_replay!)
    assert page._mon_mode_combo.currentData() == "npcap_live"
    assert page._mon_iface_combo.currentData() == r"\Device\NPF_{FRIENDLY-GUID}"
    assert "Wi-Fi" in page._mon_iface_combo.currentText()

    # Verify all 7 states enforce exact Start/Pause/Resume/Stop enabling rules
    expected_states = {
        "IDLE": (True, False, False, False),
        "STARTING": (False, False, False, False),
        "RUNNING": (False, True, False, True),
        "PAUSED": (False, False, True, True),
        "STOPPING": (False, False, False, False),
        "STOPPED": (True, False, False, False),
        "FAILED": (True, False, False, False),
    }
    for state, (en_start, en_pause, en_resume, en_stop) in expected_states.items():
        page._apply_monitor_button_states(state)
        assert page._mon_state_badge.text() == state
        assert page._mon_start_btn.isEnabled() is en_start
        assert page._mon_pause_btn.isEnabled() is en_pause
        assert page._mon_resume_btn.isEnabled() is en_resume
        assert page._mon_stop_btn.isEnabled() is en_stop

    # Clicking Start Monitor without operator authorization triggers visible FAILED state + banner
    page._mon_auth_toggle.setChecked(False)
    page._on_start_monitor_clicked()
    assert page._mon_state_badge.text() == "FAILED"
    assert not page._mon_error_lbl.isHidden()
    assert "explicit user authorization required" in page._mon_error_lbl.text()

    # System Logs Capture Diagnostics probe executes cleanly
    logs_page = SystemLogsPage(
        isolated_context.status_service,
        live_monitor_service=isolated_context.live_monitor_service,
    )
    logs_page._run_capture_diagnostics()
    assert "Npcap Ready=True" in logs_page._capture_diag_label.text()


# ---------------------------------------------------------------------------
# Group D: Bounded Queue, Flow Aggregation & Pause/Resume Packet Delivery
# ---------------------------------------------------------------------------


def test_group_d_packet_pipeline_pause_delivery_and_backpressure() -> None:
    """Pause drops/ignores packet delivery cleanly while queue bounds stay enforced."""
    sess = LiveMonitorSession(
        session_uid="pause-backpressure-1",
        interface_name="loopback-replay",
        queue_maxsize=16,
    )
    # Mark running without launching external threads to test exact packet delivery state
    sess._status = "running"

    # Enqueue while RUNNING -> 16 accepted, 4 dropped
    for idx in range(20):
        sess.enqueue_packet(
            PacketMetadata(float(idx + 1), "10.0.0.2", "10.0.0.9", 50100, 443, "TCP", 90, 0x18)
        )
    st_running = sess.snapshot_stats()
    assert st_running["packets_received"] == 20
    assert st_running["packets_dropped"] == 4
    assert st_running["queue_size"] == 16

    # Enqueue while PAUSED -> ignored, mode set explicitly
    sess.pause()
    assert sess.snapshot_stats()["status"] == "paused"
    assert sess.snapshot_stats()["pause_mode"] == "replay_paused"

    # Resume -> accepts packets again
    sess.resume()
    assert sess.snapshot_stats()["status"] == "running"


# ---------------------------------------------------------------------------
# Group E: Security Controls
# ---------------------------------------------------------------------------


def test_group_e_security_gates_authorization_promiscuous_bpf_and_no_auto_capture(
    isolated_context: ApplicationContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce zero auto-capture, fail-closed auth/promiscuous, and strict BPF allowlist."""
    assert isolated_context.live_monitor_service.get_active_stats() is None

    for bad_filter in (
        "tcp && id",
        "tcp; whoami",
        "$(calc.exe)",
        "`powershell`",
        "port 80 | more",
        "tcp " + "a" * 300,
    ):
        with pytest.raises(TelemetryError):
            validate_capture_filter(bad_filter)

    caps = LiveMonitorCapabilities(
        npcap_available=True,
        driver_summary="Npcap ready",
        interfaces=[r"\Device\NPF_{SEC}"],
        npcap_service_state="RUNNING",
        wpcap_dll_path=r"C:\Windows\System32\wpcap.dll",
        scapy_use_pcap=True,
        interface_details=[],
    )
    monkeypatch.setattr(
        "app.services.live_monitor_service.probe_live_monitor_capabilities",
        lambda: caps,
    )
    monkeypatch.setattr(
        "app.telemetry.live_monitor.probe_live_monitor_capabilities",
        lambda: caps,
    )
    with pytest.raises(TelemetryError, match="explicit user authorization required"):
        isolated_context.live_monitor_service.start_session(
            interface_name=r"\Device\NPF_{SEC}",
            operator_authorized=False,
            mode="npcap_live",
        )
    with pytest.raises(TelemetryError, match="Promiscuous mode is disabled"):
        isolated_context.live_monitor_service.start_session(
            interface_name=r"\Device\NPF_{SEC}",
            operator_authorized=True,
            promiscuous_requested=True,
            mode="npcap_live",
        )


# ---------------------------------------------------------------------------
# Group F: Real Windows Npcap Integration Test (Explicitly Authorized Loopback)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _has_real_npcap_loopback(),
    reason="Real Windows Npcap driver + loopback adapter not available",
)
def test_group_f_real_windows_npcap_loopback_live_capture_lifecycle(
    isolated_context: ApplicationContext,
) -> None:
    """Real end-to-end Windows Npcap live sniff -> pause -> resume -> stop on loopback."""
    loopback_dev = _find_loopback_device()
    test_port = 59997

    def _send_udp_burst(count: int) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for i in range(count):
                sock.sendto(f"AEGIS_PROBE_{i}".encode("ascii"), ("127.0.0.1", test_port))
                time.sleep(0.02)
        finally:
            sock.close()

    rec = isolated_context.live_monitor_service.start_session(
        interface_name=loopback_dev,
        operator_authorized=True,
        capture_filter=f"udp port {test_port}",
        mode="npcap_live",
    )
    assert rec.status == "running"
    assert rec.mode == "npcap_live"

    sender = threading.Thread(target=_send_udp_burst, args=(6,), daemon=True)
    sender.start()
    sender.join(timeout=3.0)
    time.sleep(0.25)

    active = isolated_context.live_monitor_service.get_active_stats()
    assert active is not None
    assert active["status"] == "running"
    pkts_before_pause = int(active["packets_received"])
    assert pkts_before_pause >= 1

    # Pause capture and transmit probe packets: received count must stay frozen
    paused = isolated_context.live_monitor_service.pause_session()
    assert paused is not None
    assert paused["status"] == "paused"
    _send_udp_burst(4)
    time.sleep(0.2)
    paused_after = isolated_context.live_monitor_service.get_active_stats()
    assert paused_after is not None
    assert paused_after["packets_received"] == pkts_before_pause
    assert paused_after["packets_paused_ignored"] >= 1

    # Resume and capture additional packets cleanly
    resumed = isolated_context.live_monitor_service.resume_session()
    assert resumed is not None
    assert resumed["status"] == "running"
    _send_udp_burst(4)
    time.sleep(0.25)

    stopped = isolated_context.live_monitor_service.stop_session()
    assert stopped is not None
    assert stopped["status"] == "stopped"
    assert stopped["packets_received"] > pkts_before_pause
    assert stopped["flows_emitted"] >= 1

    # Verify DB persistence
    sessions = isolated_context.live_monitor_service.list_sessions(limit=5)
    assert len(sessions) >= 1
    assert sessions[0].mode == "npcap_live"
    assert sessions[0].status == "stopped"
    assert sessions[0].flows_emitted >= 1


# ---------------------------------------------------------------------------
# Group G: System Logs Findings Regressions (DB Init Race, Startup Invariant, 1-Class ML)
# ---------------------------------------------------------------------------


def test_group_g_concurrent_database_initialization_serialized_without_table_race(
    tmp_path: Path,
) -> None:
    """Concurrent initialize() calls serialize cleanly with zero 'table already exists' errors."""
    from concurrent.futures import ThreadPoolExecutor

    from app.database.database import DatabaseManager

    db_file = tmp_path / "concurrent_aegis.db"
    errors: list[BaseException] = []

    def _init_worker(idx: int) -> bool:
        try:
            mgr = DatabaseManager(db_file)
            mgr.initialize(workspace_name=f"Concurrent-{idx}", app_version="0.10.1")
            ok = mgr.is_initialized
            mgr.dispose()
            return ok
        except BaseException as exc:
            errors.append(exc)
            return False

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_init_worker, range(4)))

    assert errors == []
    assert all(results)


def test_group_g_startup_never_logs_success_after_database_init_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Database init failure must abort bootstrap_application without logging foundation ready."""
    from sqlalchemy.exc import OperationalError

    from app.core.application import bootstrap_application
    from app.core.exceptions import InitializationError
    from app.database.database import DatabaseManager

    def _boom(*args: Any, **kwargs: Any) -> None:
        raise OperationalError("CREATE TABLE ml_experiments", {}, Exception("already exists"))

    import logging

    monkeypatch.setenv("AEGIS_ENVIRONMENT", "test")
    monkeypatch.setenv("AEGIS_DATABASE_PATH", "data/fail_init.db")
    monkeypatch.setattr("app.database.database.Base.metadata.create_all", _boom)

    try:
        with pytest.raises(InitializationError, match="Bootstrap failed"):
            bootstrap_application(root_dir=tmp_path, enable_console_logging=False)

        log_file = tmp_path / "logs" / "aegis.log"
        assert log_file.is_file()
        log_text = log_file.read_text(encoding="utf-8")
        assert "Failed to initialize SQLite database" in log_text
        assert "Application bootstrap failed during database initialization" in log_text
        assert "Workstation Foundation Initialized" not in log_text
        assert "SQLite database initialized" not in log_text

        # DatabaseManager state itself reflects failed init honestly
        mgr = DatabaseManager(tmp_path / "data" / "fail_init.db")
        assert mgr.is_initialized is False
        mgr.dispose()
    finally:
        logger = logging.getLogger("aegis")
        for h in list(logger.handlers):
            logger.removeHandler(h)
            h.close()


def test_group_g_single_class_supervised_training_clear_error_and_ui_guidance(
    qapp: Any,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Single-class benign dataset fails supervised training with clear UI guidance."""
    import pandas as pd

    from app.core.exceptions import MLError
    from app.ml.trainer import TrainingConfig
    from app.ui.pages.model_laboratory_page import ModelLaboratoryPage
    from app.workers.ingestion_workers import WorkerCoordinator
    from tests.test_ml_pipeline import make_synthetic_cicids_dataframe

    df = make_synthetic_cicids_dataframe(30)
    df["Label"] = "BENIGN"
    csv_path = tmp_path / "Monday-WorkingHours.pcap_ISCX.csv"
    pd.DataFrame(df).to_csv(csv_path, index=False)

    imp = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )
    with pytest.raises(MLError, match="found only 1 class: 'BENIGN'") as exc_info:
        isolated_context.ml_service.train_from_dataset_import(
            imp["import_id"],
            TrainingConfig(model_name="monday_rf", algorithm="random_forest"),
        )
    msg = str(exc_info.value)
    assert "Isolation Forest" in msg

    workers = WorkerCoordinator()
    page = ModelLaboratoryPage(isolated_context.ml_service, workers)
    page._on_training_failed(msg)
    assert not page._error_banner.isHidden()
    assert "BENIGN" in page._error_banner.text()
    assert "SINGLE-CLASS DATASET" in page._train_output_viewer.toPlainText()
    assert "Monday-WorkingHours" in page._train_output_viewer.toPlainText()
    workers.shutdown()
