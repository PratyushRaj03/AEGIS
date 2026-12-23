"""System status, module registry, and foundation diagnostics service."""

from __future__ import annotations

import json
import platform
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
class InvestigationSummaryItem:
    """Compact summary row representing a persisted LangGraph investigation."""

    investigation_uid: str
    title: str
    status: str
    steps_executed: int
    created_at: str


@dataclass(frozen=True, slots=True)
class IncidentSummaryItem:
    """Compact summary row representing a persisted security incident."""

    incident_uid: str
    title: str
    severity: str
    confirmation_state: str
    status: str
    updated_at: str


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
    network_summary: dict[str, int] = field(default_factory=dict)
    threat_summary: dict[str, int | str] = field(default_factory=dict)
    ml_summary: dict[str, int | str] = field(default_factory=dict)
    agent_summary: dict[str, int | str] = field(default_factory=dict)
    recent_investigations: tuple[InvestigationSummaryItem, ...] = ()
    recent_incidents: tuple[IncidentSummaryItem, ...] = ()
    incident_severity_distribution: dict[str, int] = field(default_factory=dict)
    recent_detections: tuple[dict[str, Any], ...] = ()
    recent_jobs: tuple[dict[str, Any], ...] = ()
    local_ioc_count: int = 0
    soc_analytics: dict[str, Any] = field(default_factory=dict)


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
        subtitle="ML flow predictions, score separation, feature drivers & triage handoff",
        planned_phase="UI Milestone 2 (Active)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Unified Threat Detection console inspecting validated ML FlowPrediction & "
            "NetworkFlow records, strictly separating supervised probabilities from "
            "IsolationForest anomaly scores, feature drivers, and incident escalation."
        ),
        planned_capabilities=(
            "Searchable, filterable detection explorer with SHA-256 model integrity gate",
            "Feature-driver breakdown comparing model importances with canonical flow metrics",
            "One-click handoff to LangGraph Investigation Lab or Suspected Incident cases",
        ),
        future_stack=("Scikit-learn", "PyQtGraph", "SQLite"),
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
        subtitle="Offline JSON IOC catalog management & privacy-preserving enrichment",
        planned_phase="UI Milestone 2 (Active)",
        implemented=True,
        status_badge="ACTIVE",
        description=(
            "Offline-first Threat Intelligence workbench managing curated local JSON IOCs "
            "(IPv4, IPv6, CIDR, Domain, URL, Hash) and optional keyless external enrichment "
            "with RFC1918 private-IP egress protection."
        ),
        planned_capabilities=(
            "Full CRUD local IOC catalog management with validated JSON/CSV import",
            "Privacy-preserving IOC enrichment via ThreatIntelligenceAgent",
            "Direct indicator handoff to AI Agents, Investigation Lab, and Incident Reports",
        ),
        future_stack=("Pydantic", "SQLite", "HTTP/JSON"),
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
        events = self._database.fetch_recent_events(limit=12) if db_ok else []
        net_overview = self._database.get_network_overview() if db_ok else {}
        pred_summary = self._database.get_prediction_summary() if db_ok else {}
        dataset_imports = self._database.list_dataset_imports(limit=50) if db_ok else []
        ml_experiments = self._database.list_ml_experiments(limit=50) if db_ok else []
        trained_models = self._database.list_trained_models(limit=100) if db_ok else []
        validated_models = [m for m in trained_models if m.validation_status == "validated"]
        agent_runs = self._database.list_agent_runs(limit=50) if db_ok else []
        completed_agent_runs = [r for r in agent_runs if r.status == "completed"]
        failed_agent_runs = [r for r in agent_runs if r.status == "failed"]
        investigations = self._database.list_investigations(limit=50) if db_ok else []
        completed_inv = [inv for inv in investigations if inv.status == "completed"]
        incidents = self._database.list_incidents(limit=100) if db_ok else []
        open_inc = [inc for inc in incidents if inc.status != "Closed"]
        confirmed_inc = [inc for inc in incidents if inc.confirmation_state == "Confirmed"]
        high_crit_inc = [inc for inc in open_inc if inc.severity in ("Critical", "High")]

        log_size_kb = 0.0
        if self._log_file.exists():
            log_size_kb = round(self._log_file.stat().st_size / 1024.0, 2)

        total_flows = int(net_overview.get("total_flows", 0))
        total_packets = int(net_overview.get("total_packets", 0))
        total_bytes = int(net_overview.get("total_bytes", 0))
        capture_count = int(net_overview.get("capture_count", 0))
        net_value = f"{total_flows:,} FLOWS" if total_flows > 0 else "READY · 0 FLOWS"
        net_detail = (
            f"{capture_count} capture(s) • {total_packets:,} packets ingested"
            if capture_count > 0
            else "PCAP/PCAPNG & CSV pipelines active — no captures imported yet"
        )

        model_count = len(validated_models)
        active_models = [m for m in validated_models if getattr(m, "is_active", False)]
        featured_model = (
            active_models[0]
            if active_models
            else (validated_models[0] if validated_models else None)
        )
        model_value = f"{model_count} VALIDATED" if model_count > 0 else "READY · 0 MODELS"
        model_detail = (
            f"Active: {featured_model.model_name} {featured_model.model_version}"
            if featured_model is not None
            else "Model Laboratory active — import a CSV dataset to train models"
        )

        best_f1 = self._extract_best_f1(ml_experiments)
        completed_exps = sum(1 for e in ml_experiments if e.status == "completed")
        failed_exps = sum(1 for e in ml_experiments if e.status == "failed")
        total_preds = int(pred_summary.get("total_predictions", 0))
        suspicious_preds = int(pred_summary.get("suspicious_predictions", 0))
        benign_preds = int(pred_summary.get("benign_predictions", 0))

        subsystems = (
            SubsystemIndicator(
                key="system_health",
                label="System Health",
                value="OPERATIONAL" if db_ok else "DEGRADED",
                state="active" if db_ok else "error",
                detail=(
                    f"Shell v{self._settings.app_version} • SQLite WAL "
                    f"{'Connected' if db_ok else 'Unavailable'}"
                ),
                is_demo=False,
            ),
            SubsystemIndicator(
                key="network_monitor",
                label="Network Activity",
                value=net_value,
                state="active" if db_ok else "error",
                detail=net_detail,
                is_demo=False,
            ),
            SubsystemIndicator(
                key="threat_detection",
                label="Threat Monitoring",
                value=(
                    f"{len(open_inc)} OPEN CASE(S)"
                    if open_inc
                    else (f"{suspicious_preds:,} FLAGGED" if suspicious_preds > 0 else "CLEAR")
                ),
                state=(
                    "error"
                    if high_crit_inc
                    else ("standby" if (open_inc or suspicious_preds > 0) else "active")
                ),
                detail=(
                    f"{suspicious_preds:,} suspicious ML flow(s) of {total_preds:,} scored • "
                    f"{len(confirmed_inc)} confirmed incident(s)"
                ),
                is_demo=False,
            ),
            SubsystemIndicator(
                key="ai_agents",
                label="AI Agents & Graph",
                value=f"6 AGENTS · {len(completed_inv)} INV",
                state="active" if db_ok else "error",
                detail=(
                    f"{len(completed_agent_runs)} completed solo run(s) • "
                    f"{len(completed_inv)} orchestrated investigation(s)"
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

        recent_investigations = tuple(
            InvestigationSummaryItem(
                investigation_uid=inv.investigation_uid,
                title=inv.title,
                status=inv.status,
                steps_executed=int(inv.steps_executed or 0),
                created_at=(
                    inv.started_at.strftime("%Y-%m-%d %H:%M UTC")
                    if inv.started_at is not None
                    else "—"
                ),
            )
            for inv in investigations[:6]
        )

        recent_incidents = tuple(
            IncidentSummaryItem(
                incident_uid=inc.incident_uid,
                title=inc.title,
                severity=inc.severity,
                confirmation_state=inc.confirmation_state,
                status=inc.status,
                updated_at=inc.updated_at.strftime("%Y-%m-%d %H:%M UTC"),
            )
            for inc in incidents[:6]
        )

        network_summary = {
            "capture_count": capture_count,
            "total_flows": total_flows,
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "tcp_flows": int(net_overview.get("tcp_flows", 0)),
            "udp_flows": int(net_overview.get("udp_flows", 0)),
            "other_flows": int(net_overview.get("other_flows", 0)),
            "active_jobs": int(net_overview.get("active_jobs", 0)),
            "dataset_imports": len(dataset_imports),
        }

        threat_summary: dict[str, int | str] = {
            "total_predictions": total_preds,
            "suspicious_predictions": suspicious_preds,
            "benign_predictions": benign_preds,
            "open_incidents": len(open_inc),
            "confirmed_incidents": len(confirmed_inc),
            "high_critical_incidents": len(high_crit_inc),
            "total_incidents": len(incidents),
        }

        ml_summary: dict[str, int | str] = {
            "total_models": len(trained_models),
            "validated_models": model_count,
            "active_model_label": (
                f"{featured_model.model_name} {featured_model.model_version}"
                if featured_model is not None
                else "None registered"
            ),
            "completed_experiments": completed_exps,
            "failed_experiments": failed_exps,
            "best_test_f1": f"{best_f1:.3f}" if best_f1 is not None else "N/A",
        }

        agent_summary: dict[str, int | str] = {
            "registered_agents": 6,
            "completed_runs": len(completed_agent_runs),
            "failed_runs": len(failed_agent_runs),
            "total_investigations": len(investigations),
            "completed_investigations": len(completed_inv),
            "latest_run_label": (
                f"{agent_runs[0].agent_name} ({agent_runs[0].status})"
                if agent_runs
                else "No agent runs recorded"
            ),
        }

        posture = (
            self._database.get_dashboard_posture_details()
            if db_ok
            else {
                "incident_severity_distribution": {},
                "confirmed_incidents": 0,
                "suspected_incidents": 0,
                "recent_jobs": [],
                "failed_jobs": 0,
                "running_jobs": 0,
                "recent_detections": [],
            }
        )
        local_ioc_file = self._paths.threat_intel_dir / "local_indicators.json"
        local_ioc_count = 0
        if local_ioc_file.exists():
            try:
                ti_raw = json.loads(local_ioc_file.read_text(encoding="utf-8"))
                entries = ti_raw.get("indicators") if isinstance(ti_raw, dict) else ti_raw
                if isinstance(entries, (dict, list)):
                    local_ioc_count = len(entries)
            except (OSError, json.JSONDecodeError):
                local_ioc_count = 0

        recent_jobs_tuple = tuple(
            {
                "id": j.id,
                "job_type": j.job_type,
                "target_name": j.target_name,
                "status": j.status,
                "progress_pct": int(j.progress_pct or 0),
                "started_at": (
                    j.started_at.strftime("%Y-%m-%d %H:%M UTC") if j.started_at else "—"
                ),
            }
            for j in posture.get("recent_jobs", ())
        )
        network_summary["failed_jobs"] = int(posture.get("failed_jobs", 0))
        network_summary["running_jobs"] = int(posture.get("running_jobs", 0))
        threat_summary["suspected_incidents"] = int(posture.get("suspected_incidents", 0))

        soc_analytics = self._collect_soc_analytics() if db_ok else {}

        return SystemStatusSnapshot(
            generated_at_utc=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            app_state="ONLINE (PHASE 10 SOC)",
            ai_engine_state="READY",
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
            network_summary=network_summary,
            threat_summary=threat_summary,
            ml_summary=ml_summary,
            agent_summary=agent_summary,
            recent_investigations=recent_investigations,
            recent_incidents=recent_incidents,
            incident_severity_distribution=posture.get("incident_severity_distribution", {}),
            recent_detections=tuple(posture.get("recent_detections", ())),
            recent_jobs=recent_jobs_tuple,
            local_ioc_count=local_ioc_count,
            soc_analytics=soc_analytics,
        )

    def _collect_soc_analytics(self) -> dict[str, Any]:
        """Collect real Phase 10 SOC operational telemetry, risk, asset, and backlog counts."""
        from sqlalchemy import func, select

        from app.database.models.incident import IncidentEvidenceRecord
        from app.database.models.ml import FlowPrediction
        from app.database.models.phase9 import ThreatIntelFeedRecord, ThreatIntelIOCRecord
        from app.database.models.phase10 import (
            AssetEntityRecord,
            CuratedTrainingSampleRecord,
            DetectionRuleRecord,
            IncidentRiskAssessmentRecord,
            LiveCaptureSessionRecord,
            RuleMatchRecord,
        )

        with self._database.session_scope() as session:
            active_mon = int(
                session.scalar(
                    select(func.count(LiveCaptureSessionRecord.id)).where(
                        LiveCaptureSessionRecord.status.in_(["running", "paused"])
                    )
                )
                or 0
            )
            total_mon = int(session.scalar(select(func.count(LiveCaptureSessionRecord.id))) or 0)
            mon_drops = int(
                session.scalar(select(func.sum(LiveCaptureSessionRecord.packets_dropped))) or 0
            )
            enabled_feeds = int(
                session.scalar(
                    select(func.count(ThreatIntelFeedRecord.id)).where(
                        ThreatIntelFeedRecord.enabled.is_(True)
                    )
                )
                or 0
            )
            total_iocs = int(session.scalar(select(func.count(ThreatIntelIOCRecord.id))) or 0)
            unreviewed_ev = int(
                session.scalar(
                    select(func.count(IncidentEvidenceRecord.id)).where(
                        IncidentEvidenceRecord.review_status == "unreviewed"
                    )
                )
                or 0
            )
            pending_curation = int(
                session.scalar(
                    select(func.count(CuratedTrainingSampleRecord.id)).where(
                        CuratedTrainingSampleRecord.review_status == "pending_review"
                    )
                )
                or 0
            )
            total_rules = int(session.scalar(select(func.count(DetectionRuleRecord.id))) or 0)
            enabled_rules = int(
                session.scalar(
                    select(func.count(DetectionRuleRecord.id)).where(
                        DetectionRuleRecord.enabled.is_(True)
                    )
                )
                or 0
            )
            rule_matches = int(session.scalar(select(func.count(RuleMatchRecord.id))) or 0)
            total_assets = int(session.scalar(select(func.count(AssetEntityRecord.id))) or 0)
            unknown_assets = int(
                session.scalar(
                    select(func.count(AssetEntityRecord.id)).where(
                        AssetEntityRecord.is_unknown_asset.is_(True)
                    )
                )
                or 0
            )
            risk_rows = list(
                session.scalars(
                    select(IncidentRiskAssessmentRecord)
                    .order_by(IncidentRiskAssessmentRecord.id.desc())
                    .limit(15)
                ).all()
            )
            risk_rows.reverse()
            pred_cats = session.execute(
                select(FlowPrediction.predicted_class, func.count(FlowPrediction.id))
                .group_by(FlowPrediction.predicted_class)
                .order_by(func.count(FlowPrediction.id).desc())
                .limit(6)
            ).all()

        return {
            "monitoring": {
                "active_sessions": active_mon,
                "total_sessions": total_mon,
                "packets_dropped": mon_drops,
            },
            "feed_health": {
                "enabled_feeds": enabled_feeds,
                "total_iocs": total_iocs,
            },
            "backlog": {
                "unreviewed_evidence": unreviewed_ev,
                "pending_curation": pending_curation,
            },
            "rules": {
                "total_rules": total_rules,
                "enabled_rules": enabled_rules,
                "rule_matches": rule_matches,
            },
            "assets": {
                "total_assets": total_assets,
                "unknown_assets": unknown_assets,
            },
            "risk_trend": [
                {
                    "label": f"{r.target_type[:3]}#{r.target_id}",
                    "score": float(r.risk_score),
                    "severity": r.severity,
                }
                for r in risk_rows
            ],
            "detection_categories": {str(cls_name): int(cnt or 0) for cls_name, cnt in pred_cats},
        }

    @staticmethod
    def _extract_best_f1(experiments: list[Any]) -> float | None:
        best: float | None = None
        for exp in experiments:
            if exp.status != "completed" or not getattr(exp, "test_metrics_json", None):
                continue
            try:
                metrics = json.loads(exp.test_metrics_json)
            except (TypeError, json.JSONDecodeError):
                continue
            val = metrics.get("f1_weighted")
            if val is None:
                val = metrics.get("roc_auc")
            if isinstance(val, (int, float)):
                fval = float(val)
                if best is None or fval > best:
                    best = fval
        return best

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
