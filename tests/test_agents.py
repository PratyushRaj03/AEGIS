"""Comprehensive Phase 4 unit tests for all 6 independent defensive AI agents."""

from __future__ import annotations

import json
from pathlib import Path
from threading import Event

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from app.agents.incident_response_agent import IncidentResponseAgent
from app.agents.llm_client import OllamaClient, OllamaHealthStatus
from app.agents.log_analysis_agent import LogAnalysisAgent
from app.agents.network_monitoring_agent import NetworkMonitoringAgent
from app.agents.schemas import AgentInput
from app.agents.threat_detection_agent import ThreatDetectionAgent
from app.agents.threat_intel_agent import ThreatIntelligenceAgent
from app.core.application import ApplicationContext
from app.core.exceptions import AgentError, LLMUnavailableError, WorkerCancelledError
from app.ml.trainer import TrainingConfig
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def _write_scan_and_flood_pcap(path: Path) -> None:
    pkts = []
    # 1. Port scan fan-out from 198.51.100.44 -> 203.0.113.10 across 9 distinct ports
    for idx, port in enumerate(range(20, 29)):
        p = (
            Ether()
            / IP(src="198.51.100.44", dst="203.0.113.10")
            / TCP(sport=45000 + idx, dport=port, flags="S")
        )
        p.time = 1_700_000_000.0 + idx * 0.01
        pkts.append(p)
    # 2. High packet-rate microburst (30 unidirectional packets in 0.001s total)
    for idx in range(30):
        p = (
            Ether()
            / IP(src="198.51.100.44", dst="203.0.113.10")
            / TCP(sport=55555, dport=80, flags="S")
            / (b"X" * 180)
        )
        p.time = 1_700_000_002.0 + idx * 0.00002
        pkts.append(p)
    wrpcap(str(path), pkts)


def test_network_monitoring_agent_detects_anomalies_and_handles_empty_db(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """NetworkMonitoringAgent returns honest empty state then surfaces real scan/flood flows."""
    agent = NetworkMonitoringAgent(database=isolated_context.database)

    # Empty telemetry must never fabricate alerts
    empty_res = agent.run(AgentInput(agent_id="network_monitoring"))
    assert empty_res.status == "completed"
    assert empty_res.findings == []
    assert empty_res.metrics["flows_inspected"] == 0

    # Invalid parameters rejected explicitly
    with pytest.raises(AgentError, match="flow_limit"):
        agent.run(AgentInput(agent_id="network_monitoring", parameters={"flow_limit": 0}))

    # Import realistic synthetic scan + burst PCAP and re-analyze
    pcap_path = tmp_path / "scan_burst.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    res = agent.run(
        AgentInput(
            agent_id="network_monitoring",
            parameters={"scan_port_fanout_threshold": 6, "high_packet_rate_threshold": 100.0},
        )
    )
    assert res.status == "completed"
    assert res.metrics["flows_inspected"] >= 9
    cats = {f.category for f in res.findings}
    assert "port_scan_pattern" in cats
    assert "asymmetric_flood" in cats or "packet_rate_burst" in cats
    # Traceable evidence exists for every finding
    ev_ids = {ev.evidence_id for ev in res.evidence}
    assert all(ref in ev_ids for f in res.findings for ref in f.evidence_refs)


def test_threat_detection_agent_integrates_ml_without_retraining(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """ThreatDetectionAgent scores flows using validated Phase 3 models and checks integrity."""
    agent = ThreatDetectionAgent(
        database=isolated_context.database,
        ml_service=isolated_context.ml_service,
    )

    # 1. No models yet -> honest empty state
    empty_res = agent.run(AgentInput(agent_id="threat_detection"))
    assert empty_res.findings == []
    assert empty_res.metrics["models_available"] == 0

    # 2. Train RF + IsolationForest models without altering them inside agent
    csv_path = tmp_path / "td_train.csv"
    make_synthetic_cicids_dataframe(30).to_csv(csv_path, index=False)
    imp = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )
    rf_out = isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(model_name="td_rf", algorithm="random_forest", n_estimators=15, max_depth=6),
    )
    iso_out = isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(
            model_name="td_iforest",
            model_type="anomaly_detection",
            algorithm="isolation_forest",
            contamination=0.25,
        ),
        set_active=False,
    )
    pcap_path = tmp_path / "td_flows.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    rf_res = agent.run(
        AgentInput(
            agent_id="threat_detection",
            parameters={"model_id": rf_out["model_id"], "min_confidence": 0.0},
        )
    )
    assert rf_res.status == "completed"
    assert rf_res.metrics["flows_evaluated"] >= 9
    assert len(isolated_context.ml_service.list_models()) == 2  # Never retrained

    iso_res = agent.run(
        AgentInput(
            agent_id="threat_detection",
            parameters={"model_id": iso_out["model_id"]},
        )
    )
    assert any("NOT calibrated attack probabilities" in w for w in iso_res.warnings)

    # 3. Tampered artifact fails integrity validation cleanly inside agent
    Path(rf_out["artifact_path"]).write_bytes(b"tampered-artifact")
    with pytest.raises(AgentError, match="checksum mismatch|failed integrity"):
        agent.run(
            AgentInput(agent_id="threat_detection", parameters={"model_id": rf_out["model_id"]})
        )


def test_log_analysis_agent_detects_bursts_correlates_db_and_handles_missing(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """LogAnalysisAgent detects error bursts, redacts secrets, and skips malformed lines."""
    log_path = tmp_path / "custom_aegis.log"
    agent = LogAnalysisAgent(database=isolated_context.database, log_file=log_path)

    # Missing log file handled safely
    missing_res = agent.run(AgentInput(agent_id="log_analysis"))
    assert missing_res.status == "completed"
    assert any("not found" in w for w in missing_res.warnings)

    # Write mixed structured lines, malformed lines, and sensitive token pattern
    log_path.write_text(
        "\n".join(
            [
                "2026-12-13 10:00:00 | INFO | aegis.core | Normal startup",
                "MALFORMED CONTINUATION LINE WITHOUT PIPE DELIMITERS",
                "2026-12-13 10:01:00 | ERROR | aegis.services.ml | "
                "Model checksum mismatch for token=secret123",
                "2026-12-13 10:01:15 | ERROR | aegis.services.ml | Integrity check failed",
                "2026-12-13 10:01:30 | ERROR | aegis.services.ml | Policy blocked model load",
            ]
        ),
        encoding="utf-8",
    )
    res = agent.run(
        AgentInput(
            agent_id="log_analysis",
            parameters={"failure_burst_threshold": 3, "time_window_minutes": 5},
        )
    )
    assert res.status == "completed"
    assert res.metrics["malformed_lines_skipped"] == 1
    cats = {f.category for f in res.findings}
    assert "subsystem_failure_pattern" in cats
    assert "temporal_log_burst" in cats
    assert "security_log_indicator" in cats
    # Secret must remain redacted in evidence
    joined_ev = " ".join(ev.summary for ev in res.evidence)
    assert "secret123" not in joined_ev


def test_threat_intel_agent_offline_json_and_unavailable_distinction(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """ThreatIntelligenceAgent distinguishes local IOC matches, RFC1918, and unverified IOCs."""
    feed_file = isolated_context.paths.threat_intel_dir / "local_indicators.json"
    feed_file.write_text(
        json.dumps(
            {
                "indicators": {
                    "203.0.113.99": {
                        "severity": "critical",
                        "threat_type": "c2_server",
                        "description": "Verified lab C2 test indicator",
                        "confidence": 0.95,
                    },
                    "198.51.100.0/24": {
                        "severity": "high",
                        "threat_type": "scanner_subnet",
                        "description": "Verified lab scanner subnet",
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    agent = ThreatIntelligenceAgent(
        database=isolated_context.database,
        threat_intel_dir=isolated_context.paths.threat_intel_dir,
        external_enabled=False,
    )
    res = agent.run(
        AgentInput(
            agent_id="threat_intelligence",
            parameters={
                "indicators": ["203.0.113.99", "198.51.100.44", "10.0.0.5", "8.8.8.8"],
                "include_flow_endpoints": False,
            },
        )
    )
    assert res.metrics["matched_local"] == 2
    assert res.metrics["internal_private_scope"] == 1
    assert res.metrics["unverified_unavailable"] == 1
    assert any(f.category == "verified_threat_intel_hit" for f in res.findings)
    assert any(
        ev.source_type == "threat_intel_status" and "UNAVAILABLE" in ev.summary
        for ev in res.evidence
    )

    # Path traversal blocked
    with pytest.raises(AgentError, match="Security policy blocked"):
        agent.run(
            AgentInput(
                agent_id="threat_intelligence",
                parameters={"local_feed_file": "../../outside.json"},
            )
        )

    # Malformed local JSON handled safely without crashing
    feed_file.write_text("{corrupt-json", encoding="utf-8")
    corrupt_res = agent.run(
        AgentInput(
            agent_id="threat_intelligence",
            parameters={"indicators": ["8.8.8.8"], "include_flow_endpoints": False},
        )
    )
    assert any("Failed to parse local threat intel JSON" in w for w in corrupt_res.warnings)


def test_investigation_and_incident_response_agents_traceability_and_guardrails(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """InvestigationAgent correlates persisted runs and IR emits defensive-only advice."""
    # Run Network Monitoring and Threat Intel via AgentService so DB holds persisted upstream runs
    pcap_path = tmp_path / "corr.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    feed_file = isolated_context.paths.threat_intel_dir / "local_indicators.json"
    feed_file.write_text(
        json.dumps(
            {
                "indicators": {
                    "198.51.100.44": {
                        "severity": "high",
                        "threat_type": "port_scanner",
                        "description": "Corroborated source IP",
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    isolated_context.agent_service.run_agent(
        AgentInput(
            agent_id="network_monitoring",
            parameters={"scan_port_fanout_threshold": 5},
        )
    )
    isolated_context.agent_service.run_agent(
        AgentInput(agent_id="threat_intelligence", parameters={"include_flow_endpoints": True})
    )

    inv_out = isolated_context.agent_service.run_agent(AgentInput(agent_id="investigation"))
    inv_res = inv_out["result"]
    assert inv_res["metrics"]["sources_correlated"] == 2
    assert inv_res["metrics"]["timeline_events"] >= 2
    assert any(f["category"] == "cross_agent_correlation" for f in inv_res["findings"])
    ev_ids = {ev["evidence_id"] for ev in inv_res["evidence"]}
    assert all(ref in ev_ids for f in inv_res["findings"] for ref in f["evidence_refs"])

    ir_out = isolated_context.agent_service.run_agent(AgentInput(agent_id="incident_response"))
    ir_res = ir_out["result"]
    assert ir_res["metrics"]["recommendations_count"] >= 1
    assert ir_res["metrics"]["auto_actions_executed"] == 0
    for rec in ir_res["findings"]:
        assert rec["metadata"]["automation_policy"] == "ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED"
        assert rec["metadata"]["auto_executed"] is False


def test_ollama_fallback_and_agent_cancellation(
    isolated_context: ApplicationContext,
) -> None:
    """Unavailable Ollama falls back cleanly; pre-set cancel event stops execution."""
    unreachable_client = OllamaClient(base_url="http://127.0.0.1:59999", timeout_sec=2)
    agent = NetworkMonitoringAgent(
        database=isolated_context.database,
        llm_client=unreachable_client,
    )
    res = agent.run(AgentInput(agent_id="network_monitoring", use_llm=True))
    assert res.status == "completed"
    assert res.execution_mode == "deterministic_fallback"
    assert res.llm_used is False
    assert any(
        "deterministic fallback" in w.lower() or "unavailable" in w.lower() for w in res.warnings
    )

    # Mock available Ollama path without live daemon
    class _FakeOllama(OllamaClient):
        def check_health(self) -> OllamaHealthStatus:
            return OllamaHealthStatus(
                available=True,
                base_url="http://127.0.0.1:11434",
                models=("llama3.2:latest",),
                detail="Fake Ollama online",
            )

        def synthesize_analysis(
            self, *, agent_name: str, structured_payload: dict, model: str | None = None
        ) -> str:
            return f"Grounded summary for {agent_name} ({model})"

    hybrid_agent = IncidentResponseAgent(
        database=isolated_context.database,
        llm_client=_FakeOllama(),
    )
    hybrid_res = hybrid_agent.run(
        AgentInput(agent_id="incident_response", use_llm=True, llm_model="llama3.2")
    )
    assert hybrid_res.execution_mode == "ollama_hybrid"
    assert hybrid_res.llm_used is True
    assert "Grounded summary" in hybrid_res.summary

    cancel_ev = Event()
    cancel_ev.set()
    with pytest.raises(WorkerCancelledError):
        isolated_context.agent_service.run_agent(
            AgentInput(agent_id="network_monitoring"),
            cancel_event=cancel_ev,
        )


def test_security_type_validation_http_cap_and_secret_redaction(
    isolated_context: ApplicationContext,
) -> None:
    """Boolean coercion, bad URLs, oversized HTTP payloads, and DB secret leaks are blocked."""
    with pytest.raises(AgentError, match="integer"):
        isolated_context.agent_service.run_agent(
            AgentInput(agent_id="network_monitoring", parameters={"flow_limit": True})
        )

    with pytest.raises(AgentError, match="numeric"):
        isolated_context.agent_service.run_agent(
            AgentInput(agent_id="threat_detection", parameters={"min_confidence": False})
        )

    with pytest.raises(AgentError, match="http:// or https://"):
        isolated_context.agent_service.run_agent(
            AgentInput(
                agent_id="threat_intelligence",
                parameters={
                    "enable_external_adapter": True,
                    "external_adapter_url": "file:///C:/Windows/win.ini",
                },
            )
        )

    with pytest.raises(AgentError, match=".json"):
        isolated_context.agent_service.run_agent(
            AgentInput(
                agent_id="threat_intelligence",
                parameters={"local_feed_file": "not_a_json.txt"},
            )
        )

    # Secrets inside persisted agent inputs are redacted before SQLite insert
    res = isolated_context.agent_service.run_agent(
        AgentInput(
            agent_id="threat_intelligence",
            parameters={
                "indicators": ["api_key=super_secret_token_99"],
                "include_flow_endpoints": False,
            },
        )
    )
    stored = isolated_context.agent_service.get_run(res["run_id"])
    assert stored is not None
    assert "super_secret_token_99" not in stored.input_json
    assert "[REDACTED]" in stored.input_json

    # Oversized Ollama HTTP payload is rejected cleanly
    class _OversizedResp:
        def read(self, n: int = -1) -> bytes:
            return b"A" * n

    with pytest.raises(LLMUnavailableError, match="1 MB safety limit"):
        OllamaClient._read_bounded_json(_OversizedResp())


def test_large_log_streaming_tail_memory_and_duplicate_agent_guard(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """LogAnalysisAgent streams tail safely and AgentService blocks concurrent duplicate runs."""
    big_log = tmp_path / "huge.log"
    early_errors = [
        f"2026-12-13 01:00:00 | ERROR | legacy.mod | Old error line {i}" for i in range(1, 501)
    ]
    recent_info = [
        f"2026-12-13 09:00:00 | INFO | core.app | Healthy event {i}" for i in range(1, 501)
    ]
    big_log.write_text("\n".join(early_errors + recent_info), encoding="utf-8")

    agent = LogAnalysisAgent(database=isolated_context.database, log_file=big_log)
    res = agent.run(
        AgentInput(
            agent_id="log_analysis",
            parameters={"max_lines": 150, "include_db_events": False},
        )
    )
    # Tail streaming processed strictly the last 150 INFO lines, never matching old errors
    assert res.metrics["log_lines_parsed"] == 150
    assert res.findings == []

    # Simulate an already-active in-process run lock for an agent
    isolated_context.agent_service._active_agents.add("log_analysis")
    try:
        with pytest.raises(AgentError, match="already running"):
            isolated_context.agent_service.run_agent(AgentInput(agent_id="log_analysis"))
    finally:
        isolated_context.agent_service._active_agents.discard("log_analysis")


def test_agents_package_imports_without_circular_service_dependency() -> None:
    """Importing app.agents before app.services in a fresh process must not raise ImportError."""
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-c", "import app.agents.schemas; import app.services.agent_service"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
