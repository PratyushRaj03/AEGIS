"""System status, module registry, and foundation diagnostics service."""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from app.config.logging_config import get_logger
from app.config.settings import AppSettings
from app.core.paths import AppPaths
from app.database.database import DatabaseManager

logger = get_logger("services.system_status")


@dataclass(frozen=True, slots=True)
class SubsystemIndicator:
    """Represents the operational state of a subsystem or planned capability."""

    key: str
    label: str
    value: str
    state: str  # "active", "standby", "planned", "error"
    detail: str
    is_demo: bool = False


@dataclass(frozen=True, slots=True)
class ActivityEntry:
    """Represents a real local application log event or labelled placeholder."""

    timestamp: str
    level: str
    source: str
    title: str
    detail: str
    is_demo: bool


@dataclass(frozen=True, slots=True)
class ModuleDescriptor:
    """Metadata describing each navigation module in the AEGIS workstation."""

    key: str
    title: str
    nav_label: str
    subtitle: str
    planned_phase: str
    implemented: bool
    status_badge: str
    description: str
    planned_capabilities: tuple[str, ...]
    future_stack: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SystemStatusSnapshot:
    """Immutable snapshot consumed by UI views to render workstation status."""

    generated_at_utc: str
    app_state: str
    ai_engine_state: str
    database_connected: bool
    database_path: str
    log_file_path: str
    log_size_kb: float
    python_version: str
    os_summary: str
    workspace_name: str
    operator_name: str
    subsystems: tuple[SubsystemIndicator, ...]
    recent_activity: tuple[ActivityEntry, ...]
    metadata_map: dict[str, str]


MODULES: tuple[ModuleDescriptor, ...] = (
    ModuleDescriptor(
        key="command_center",
        title="Command Center",
        nav_label="Command Center",
        subtitle="Workstation overview, readiness, and local telemetry",
        planned_phase="Phase 1 (Active Shell)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Unified desktop overview displaying real local application health, SQLite "
            "persistence status, rotating log telemetry, and clearly labelled placeholder "
            "panels for upcoming AI and detection pipelines."
        ),
        planned_capabilities=(
            "Real-time telemetry aggregation across network and endpoint sensors",
            "Live LangGraph autonomous investigation queue",
            "Consolidated threat severity posture and incident escalation controls",
        ),
        future_stack=("PySide6", "PyQtGraph", "SQLite", "FastAPI"),
    ),
    ModuleDescriptor(
        key="network_monitor",
        title="Network Monitor",
        nav_label="Network Monitor",
        subtitle="Offline PCAP telemetry, bidirectional flows, and dataset explorer",
        planned_phase="Phase 2 (Active)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Offline PCAP/PCAPNG telemetry ingestion, bidirectional network flow extraction, "
            "PyQtGraph traffic visualization, and CICIDS2017/UNSW-NB15 dataset management."
        ),
        planned_capabilities=(
            "Streaming .pcap/.pcapng header-only ingestion without payload storage",
            "Bidirectional TCP/UDP/ICMP flow extraction & StandardFlowFeatures mapping",
            "Live PyQtGraph time-series and protocol charts plus CSV dataset normalization",
        ),
        future_stack=("Scapy", "PyQtGraph", "Pandas", "SQLite"),
    ),
    ModuleDescriptor(
        key="threat_detection",
        title="Threat Detection",
        nav_label="Threat Detection",
        subtitle="ML anomaly scoring, signature matching, and alert triage",
        planned_phase="Phase 4 (Planned)",
        implemented=False,
        status_badge="PLANNED",
        description=(
            "Detection pipeline combining custom PyTorch and Scikit-learn classifiers "
            "with deterministic heuristics to surface anomalous network and host activity."
        ),
        planned_capabilities=(
            "Real-time anomaly scoring with calibrated confidence thresholds",
            "MITRE ATT&CK technique tagging and severity scoring",
            "Alert deduplication and triage handoff to Investigation Lab",
        ),
        future_stack=("PyTorch", "Scikit-learn", "NumPy"),
    ),
    ModuleDescriptor(
        key="investigation_lab",
        title="Investigation Lab",
        nav_label="Investigation Lab",
        subtitle="Interactive evidence workspace, timeline reconstruction, and log correlation",
        planned_phase="Phase 4 (Planned)",
        implemented=False,
        status_badge="PLANNED",
        description=(
            "Analyst workbench for correlating security logs, inspecting artifacts, and "
            "reviewing autonomous LangGraph investigation traces step by step."
        ),
        planned_capabilities=(
            "Multi-source log correlation and timeline reconstruction",
            "Entity relationship graphs (IPs, hosts, processes, hashes)",
            "Human-in-the-loop approval checkpoints for AI findings",
        ),
        future_stack=("LangGraph", "SQLAlchemy", "PyQtGraph"),
    ),
    ModuleDescriptor(
        key="threat_intelligence",
        title="Threat Intelligence",
        nav_label="Threat Intelligence",
        subtitle="IOC enrichment, reputation lookups, and local threat knowledge base",
        planned_phase="Phase 4 (Planned)",
        implemented=False,
        status_badge="PLANNED",
        description=(
            "Local indicator-of-compromise (IOC) repository and enrichment pipeline for "
            "IPs, domains, file hashes, and adversary TTP context."
        ),
        planned_capabilities=(
            "Local IOC cache and STIX/TAXII feed ingestion",
            "Automated reputation and WHOIS/ASN enrichment",
            "Cross-investigation indicator matching",
        ),
        future_stack=("FastAPI", "SQLite", "Pydantic"),
    ),
    ModuleDescriptor(
        key="ai_agents",
        title="AI Agents",
        nav_label="AI Agents",
        subtitle="Multi-agent LangGraph orchestration and local Ollama LLM runtime",
        planned_phase="Phase 5 (Planned)",
        implemented=False,
        status_badge="PLANNED",
        description=(
            "Control plane for specialized cybersecurity agents (Triage, Network Analyst, "
            "Log Investigator, Threat Intel, Report Writer) coordinated via LangGraph."
        ),
        planned_capabilities=(
            "LangGraph state-machine visualization and execution tracing",
            "Local Ollama model routing and prompt/tool sandboxing",
            "Deterministic audit trails for every agent tool call",
        ),
        future_stack=("LangGraph", "LangChain", "Ollama", "FastAPI"),
    ),
    ModuleDescriptor(
        key="incident_reports",
        title="Incident Reports",
        nav_label="Incident Reports",
        subtitle="Structured incident documentation, executive summaries, and evidence export",
        planned_phase="Phase 5 (Planned)",
        implemented=False,
        status_badge="PLANNED",
        description=(
            "Automated and analyst-reviewed incident reporting workspace producing "
            "auditable Markdown, PDF, and JSON case bundles."
        ),
        planned_capabilities=(
            "Structured root-cause and impact summaries",
            "Evidence attachment and remediation checklists",
            "Offline export to Markdown/PDF case archives",
        ),
        future_stack=("LangChain", "Pydantic", "SQLite"),
    ),
    ModuleDescriptor(
        key="model_laboratory",
        title="Model Laboratory",
        nav_label="Model Laboratory",
        subtitle="ML training, leakage-safe evaluation, and versioned model registry",
        planned_phase="Phase 3 (Active)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Offline CPU-friendly machine learning workspace for training Scikit-learn "
            "threat classifiers and Isolation Forest anomaly detectors on aegis.flow.v1."
        ),
        planned_capabilities=(
            "Leakage-audited train/validation/test splits and train-only preprocessing",
            "Per-class evaluation reports, confusion matrices, ROC/PR-AUC & feature importance",
            "SHA-256 versioned model registry with flow inference integration",
        ),
        future_stack=("Scikit-learn", "Joblib", "PyQtGraph", "SQLite"),
    ),
    ModuleDescriptor(
        key="system_logs",
        title="System Logs",
        nav_label="System Logs",
        subtitle="Live application diagnostics, rotating log inspection, and audit records",
        planned_phase="Phase 1 (Diagnostics View)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Local application log viewer reading structured entries from the rotating "
            "AEGIS log file for startup diagnostics and future agent execution auditing."
        ),
        planned_capabilities=(
            "Level filtering (DEBUG, INFO, WARNING, ERROR) and live tailing",
            "Agent execution trace correlation",
            "Diagnostic bundle export with automatic credential redaction",
        ),
        future_stack=("Python logging", "RotatingFileHandler", "PySide6"),
    ),
    ModuleDescriptor(
        key="settings",
        title="Settings",
        nav_label="Settings",
        subtitle="Workstation configuration, paths, database status, and environment controls",
        planned_phase="Phase 1 (Read-Only Config View)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Displays active Pydantic configuration values (with secrets redacted), "
            "runtime paths, local database metadata, and upcoming AI runtime endpoints."
        ),
        planned_capabilities=(
            "Interactive local profile and retention policy editor",
            "Local Ollama endpoint connectivity tester",
            "Theme density and workstation layout preferences",
        ),
        future_stack=("Pydantic", "SQLite", "PySide6"),
    ),
)


class SystemStatusService:
    """Provides verified local workstation diagnostics and module metadata."""

    def __init__(
        self,
        settings: AppSettings,
        paths: AppPaths,
        database: DatabaseManager,
        log_file: Path,
    ) -> None:
        self._settings = settings
        self._paths = paths
        self._database = database
        self._log_file = log_file

    def list_modules(self) -> tuple[ModuleDescriptor, ...]:
        """Return ordered navigation module descriptors."""
        return MODULES

    def get_module(self, key: str) -> ModuleDescriptor | None:
        """Return a module descriptor by key."""
        for module in MODULES:
            if module.key == key:
                return module
        return None

    def build_snapshot(self) -> SystemStatusSnapshot:
        """Collect current system, database, logging, and placeholder subsystem states."""
        db_ok = self._database.health_check()
        metadata = self._database.get_metadata_map() if db_ok else {}
        events = self._database.fetch_recent_events(limit=10) if db_ok else []
        net_overview = self._database.get_network_overview() if db_ok else {}
        trained_models = self._database.list_trained_models(limit=100) if db_ok else []
        validated_models = [m for m in trained_models if m.validation_status == "validated"]

        log_size_kb = 0.0
        if self._log_file.exists():
            log_size_kb = round(self._log_file.stat().st_size / 1024.0, 2)

        total_flows = int(net_overview.get("total_flows", 0))
        total_packets = int(net_overview.get("total_packets", 0))
        capture_count = int(net_overview.get("capture_count", 0))
        net_value = f"{total_flows:,} FLOWS" if total_flows > 0 else "READY · 0 FLOWS"
        net_detail = (
            f"{capture_count} capture(s) • {total_packets:,} packets ingested"
            if capture_count > 0
            else "PCAP/PCAPNG & CSV pipelines active — no captures imported yet"
        )

        model_count = len(validated_models)
        model_value = f"{model_count} VALIDATED" if model_count > 0 else "READY · 0 MODELS"
        model_detail = (
            f"Latest: {validated_models[0].model_name} {validated_models[0].model_version}"
            if model_count > 0
            else "Model Laboratory active — import a CSV dataset to train models"
        )

        subsystems = (
            SubsystemIndicator(
                key="system_health",
                label="System Health",
                value="OPERATIONAL" if db_ok else "DEGRADED",
                state="active" if db_ok else "error",
                detail=(
                    f"Shell v{self._settings.app_version} • SQLite "
                    f"{'Connected' if db_ok else 'Unavailable'}"
                ),
                is_demo=False,
            ),
            SubsystemIndicator(
                key="network_monitor",
                label="Network Monitor",
                value=net_value,
                state="active" if db_ok else "error",
                detail=net_detail,
                is_demo=False,
            ),
            SubsystemIndicator(
                key="threat_detection",
                label="Threat Detection",
                value="STANDBY",
                state="planned",
                detail="Placeholder — Automated detection triage scheduled for Phase 4",
                is_demo=True,
            ),
            SubsystemIndicator(
                key="ai_agents",
                label="Active AI Agents",
                value="0 / 0 ONLINE",
                state="standby",
                detail="Local LangGraph & Ollama orchestration disabled in Phase 3",
                is_demo=True,
            ),
            SubsystemIndicator(
                key="model_status",
                label="ML Model Runtime",
                value=model_value,
                state="active" if model_count > 0 else "standby",
                detail=model_detail,
                is_demo=False,
            ),
        )

        activity = tuple(
            ActivityEntry(
                timestamp=item.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
                level=item.level,
                source=item.source,
                title=item.title,
                detail=item.detail,
                is_demo=item.is_demo,
            )
            for item in events
        )

        return SystemStatusSnapshot(
            generated_at_utc=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            app_state="ONLINE (PHASE 3)",
            ai_engine_state="STANDBY · PHASE 4+",
            database_connected=db_ok,
            database_path=str(self._paths.database_file),
            log_file_path=str(self._log_file),
            log_size_kb=log_size_kb,
            python_version=sys.version.split()[0],
            os_summary=f"{platform.system()} {platform.release()} ({platform.machine()})",
            workspace_name=self._settings.workspace_name,
            operator_name=self._settings.operator_name,
            subsystems=subsystems,
            recent_activity=activity,
            metadata_map=metadata,
        )

    def read_recent_log_lines(self, max_lines: int = 120) -> list[str]:
        """Read the tail of the active rotating log file safely."""
        if not self._log_file.exists():
            return []
        try:
            content = self._log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            return content[-max_lines:]
        except OSError as exc:
            logger.warning("Unable to read log file %s: %s", self._log_file, exc)
            return [f"Error reading log file: {exc}"]
