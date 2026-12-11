"""Tests for PCAP validation, malformed packets, bidirectional flow extraction, and schema."""

from __future__ import annotations

from pathlib import Path
from threading import Event

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap, wrpcapng

from app.core.exceptions import TelemetryError, WorkerCancelledError
from app.schemas.flow_schema import map_pcap_flow_to_standard
from app.telemetry.capture_authorization import CaptureAuthorizationPolicy
from app.telemetry.flow_extractor import BidirectionalFlowExtractor
from app.telemetry.models import PacketMetadata
from app.telemetry.pcap_ingestor import PcapIngestor, validate_capture_file


def _build_synthetic_capture(path: Path, *, use_pcapng: bool = False) -> None:
    p1 = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51000, dport=443, flags="S")
        / Raw(load=b"SECRET_PAYLOAD_DO_NOT_STORE")
    )
    p1.time = 1_700_000_000.000
    p2 = (
        Ether()
        / IP(src="93.184.216.34", dst="192.168.1.10")
        / TCP(sport=443, dport=51000, flags="SA")
    )
    p2.time = 1_700_000_000.050
    p3 = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51000, dport=443, flags="A")
    )
    p3.time = 1_700_000_000.120
    # Bidirectional UDP packets
    p4 = Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=53000, dport=53)
    p4.time = 1_700_000_001.000
    p5 = Ether() / IP(src="8.8.8.8", dst="192.168.1.10") / UDP(sport=53, dport=53000)
    p5.time = 1_700_000_001.020
    # Non-IP / malformed-for-flow packet (Ethernet only)
    p6 = Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff", type=0x88CC)
    p6.time = 1_700_000_001.500

    pkts = [p1, p2, p3, p4, p5, p6]
    if use_pcapng:
        wrpcapng(str(path), pkts)
    else:
        wrpcap(str(path), pkts)


def test_pcap_validation_rejects_invalid_and_missing_files(tmp_path: Path) -> None:
    """Validation must reject missing files, wrong extensions, and invalid magic headers."""
    with pytest.raises(TelemetryError):
        validate_capture_file(tmp_path / "missing.pcap")

    bad_ext = tmp_path / "notes.txt"
    bad_ext.write_text("hello", encoding="utf-8")
    with pytest.raises(TelemetryError):
        validate_capture_file(bad_ext)

    bad_magic = tmp_path / "corrupt.pcap"
    bad_magic.write_bytes(b"NOT_A_VALID_PCAP_HEADER_1234567890")
    with pytest.raises(TelemetryError):
        validate_capture_file(bad_magic)


def test_pcap_and_pcapng_bidirectional_extraction_and_no_payload(tmp_path: Path) -> None:
    """Ingestor handles TCP, UDP, malformed/non-IP frames, and omits payloads."""
    pcap_path = tmp_path / "sample.pcap"
    pcapng_path = tmp_path / "sample.pcapng"
    _build_synthetic_capture(pcap_path, use_pcapng=False)
    _build_synthetic_capture(pcapng_path, use_pcapng=True)

    ingestor = PcapIngestor()
    for path, expected_fmt in ((pcap_path, "pcap"), (pcapng_path, "pcapng")):
        res = ingestor.ingest_file(path)
        assert res.file_format == expected_fmt
        assert res.packets_total == 6
        assert res.packets_valid == 5
        assert res.packets_malformed == 1
        assert len(res.flows) == 2

        tcp_flow = next(f for f in res.flows if f.protocol == "TCP")
        assert tcp_flow.fwd_packets == 2
        assert tcp_flow.bwd_packets == 1
        assert tcp_flow.total_packets == 3
        assert "SYN:2" in (tcp_flow.tcp_flags or "")
        assert "ACK:2" in (tcp_flow.tcp_flags or "")
        assert tcp_flow.duration_sec == pytest.approx(0.12, abs=1e-3)
        assert tcp_flow.iat_mean is not None

        udp_flow = next(f for f in res.flows if f.protocol == "UDP")
        assert udp_flow.fwd_packets == 1
        assert udp_flow.bwd_packets == 1
        assert udp_flow.tcp_flags is None

        flow_dict = tcp_flow.to_dict()
        assert "payload" not in str(flow_dict).lower()
        assert "SECRET_PAYLOAD_DO_NOT_STORE" not in str(flow_dict)

        envelope = map_pcap_flow_to_standard(flow_dict)
        assert envelope.ground_truth_label is None
        assert envelope.normalized_features.protocol == "TCP"
        assert envelope.normalized_features.total_packets == 3


def test_flow_expiration_idle_and_capacity_bounds() -> None:
    """Flow extractor expires idle flows and enforces max_active_flows cap."""
    extractor = BidirectionalFlowExtractor(
        idle_timeout_sec=5.0,
        active_timeout_sec=20.0,
        max_active_flows=2,
    )
    p1 = PacketMetadata(100.0, "10.0.0.1", "10.0.0.2", 1111, 80, "TCP", 60, 0x02)
    p2 = PacketMetadata(101.0, "10.0.0.3", "10.0.0.4", 2222, 80, "TCP", 60, 0x02)
    p3 = PacketMetadata(102.0, "10.0.0.5", "10.0.0.6", 3333, 80, "TCP", 60, 0x02)

    assert extractor.process_packet(p1) == []
    assert extractor.process_packet(p2) == []
    evicted = extractor.process_packet(p3)
    assert len(evicted) == 1
    assert extractor.active_flow_count == 2

    expired = extractor.expire_flows(110.0)
    assert len(expired) == 2
    assert extractor.active_flow_count == 0


def test_pcap_ingestor_supports_cancellation(tmp_path: Path) -> None:
    """Setting cancel_event aborts streaming ingestion with WorkerCancelledError."""
    pcap_path = tmp_path / "cancel.pcap"
    _build_synthetic_capture(pcap_path)
    cancel_ev = Event()
    cancel_ev.set()

    with pytest.raises(WorkerCancelledError):
        PcapIngestor().ingest_file(pcap_path, cancel_event=cancel_ev)


def test_privacy_authorization_policy_blocks_unconfirmed_and_promiscuous() -> None:
    """Automatic capture and promiscuous mode must be rejected."""
    assert CaptureAuthorizationPolicy.evaluate_offline_pcap().allowed is True
    assert (
        CaptureAuthorizationPolicy.evaluate_live_interface_request(
            interface_name="eth0",
            user_confirmed=False,
            has_os_permission=True,
        ).allowed
        is False
    )
    assert (
        CaptureAuthorizationPolicy.evaluate_live_interface_request(
            interface_name="eth0",
            user_confirmed=True,
            has_os_permission=True,
            promiscuous_requested=True,
        ).allowed
        is False
    )
