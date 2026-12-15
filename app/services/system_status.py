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
        subtitle="Real-time alert queue and signature matching workspace",
        planned_phase="Phase 5 (Planned)",
        implemented=False,
        status_badge="PLANNED",
        description=(
            "Unified real-time alert triage console scheduled to integrate streaming telemetry, "
            "ML model scoring, and orchestrated investigation handoff."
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
        subtitle="LangGraph multi-agent orchestration & evidence workspace",
        planned_phase="Phase 5 (Active)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Coordinated multi-agent LangGraph investigation workbench driving the 6 specialized "
            "defensive agents with conditional routing, evidence provenance, and human-reviewed "
            "defensive recommendations."
        ),
        planned_capabilities=(
            "Supervisor-led LangGraph conditional routing skipping unavailable prerequisites",
            "Cross-agent timeline reconstruction with traceable evidence provenance",
            "Advisory-only defensive response guidance with explicit human approval guardrails",
        ),
        future_stack=("LangGraph", "SQLAlchemy", "PySide6", "Ollama"),
    ),
    ModuleDescriptor(
        key="threat_intelligence",
        title="Threat Intelligence",
        nav_label="Threat Intelligence",
        subtitle="IOC repository viewer and external STIX/TAXII feed synchronization",
        planned_phase="Phase 5 (Planned)",
        implemented=False,
        status_badge="PLANNED",
        description=(
            "Dedicated IOC feed manager scheduled to expand the Threat Intelligence Agent's "
            "offline JSON store with STIX/TAXII synchronization and reputation caching."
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
        subtitle="Independent defensive cybersecurity agents & optional Ollama analysis",
        planned_phase="Phase 4 (Active)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Control plane for 6 independent defensive agents (Network Monitoring, Threat "
            "Detection, Log Analysis, Threat Intelligence, Investigation, Incident Response) "
            "with deterministic fallback and optional local Ollama synthesis."
        ),
        planned_capabilities=(
            "Independent on-demand agent execution in background QThreads with cancellation",
            "Traceable evidence chains linking SQLite flows, ML predictions, logs, and IOCs",
            "Advisory-only defensive response guidance requiring explicit human approval",
        ),
        future_stack=("Pydantic", "Scikit-learn", "Ollama", "SQLite"),
    ),
    ModuleDescriptor(
        key="incident_reports",
        title="Incident Reports",
        nav_label="Incident Reports",
        subtitle="Incident case lifecycle, centralized evidence registry, and PDF/JSON reporting",
        planned_phase="Phase 7 (Active)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Incident management and reporting workbench linking investigations, traceable "
            "evidence with SHA-256 hashes, analyst notes, and ReportLab PDF / JSON exports."
        ),
        planned_capabilities=(
            "Suspected-to-confirmed incident lifecycle tracking with immutable history",
            "Centralized evidence registry preserving ML vs agent vs verified fact tiers",
            "17-section ReportLab PDF and structured JSON case report exports",
        ),
        future_stack=("ReportLab", "Pydantic", "SQLite"),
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
        agent_runs = self._database.list_agent_runs(limit=50) if db_ok else []
        completed_agent_runs = [r for r in agent_runs if r.status == "completed"]
        investigations = self._database.list_investigations(limit=50) if db_ok else []
        completed_inv = [inv for inv in investigations if inv.status == "completed"]
        incidents = self._database.list_incidents(limit=100) if db_ok else []
        open_inc = [inc for inc in incidents if inc.status != "Closed"]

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
                value="AGENT READY",
                state="active" if model_count > 0 else "standby",
                detail=(
                    "Threat Detection Agent & ML scoring active; live stream triage in Phase 5"
                ),
                is_demo=False,
            ),
            SubsystemIndicator(
                key="ai_agents",
                label="LangGraph Orchestrator",
                value=f"6 AGENTS · {len(completed_inv)} INV",
                state="active" if db_ok else "error",
                detail=(
                    f"LangGraph coordinator ready ({len(completed_agent_runs)} solo runs, "
                    f"{len(completed_inv)} orchestrated, {len(open_inc)} open incidents)"
                ),
                is_demo=False,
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
            app_state="ONLINE (PHASE 7)",
            ai_engine_state="INTEGRATED ML + REPORTING",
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
