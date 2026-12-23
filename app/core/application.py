"""Application bootstrap and lifecycle coordination for AEGIS."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from app.config.logging_config import configure_logging, get_logger
from app.config.settings import AppSettings, load_settings
from app.core.exceptions import InitializationError
from app.core.paths import AppPaths
from app.database.database import DatabaseManager
from app.services.agent_service import AgentService
from app.services.asset_service import AssetInventoryService
from app.services.correlation_service import CorrelationService
from app.services.dataset_service import DatasetService
from app.services.incident_service import IncidentService
from app.services.live_monitor_service import LiveMonitorService
from app.services.ml_service import MLService
from app.services.orchestration_service import OrchestrationService
from app.services.report_service import ReportService
from app.services.risk_service import RiskScoringService
from app.services.rules_service import DetectionRulesService
from app.services.system_status import SystemStatusService
from app.services.telemetry_service import TelemetryService
from app.services.threat_intel_service import ThreatIntelService


@dataclass(slots=True)
class ApplicationContext:
    """Holds initialized core dependencies passed into the desktop UI shell."""

    settings: AppSettings
    paths: AppPaths
    database: DatabaseManager
    status_service: SystemStatusService
    telemetry_service: TelemetryService
    dataset_service: DatasetService
    ml_service: MLService
    agent_service: AgentService
    orchestration_service: OrchestrationService
    incident_service: IncidentService
    report_service: ReportService
    threat_intel_service: ThreatIntelService
    correlation_service: CorrelationService
    live_monitor_service: LiveMonitorService
    rules_service: DetectionRulesService
    risk_service: RiskScoringService
    asset_service: AssetInventoryService
    log_file: Path


def bootstrap_application(
    *,
    root_dir: Path | None = None,
    env_file: Path | str | None = None,
    enable_console_logging: bool = True,
) -> ApplicationContext:
    """Initialize configuration, directories, logging, SQLite, and services."""
    settings = load_settings(env_file=env_file)
    paths = AppPaths.from_root(root_dir=root_dir, database_path=settings.database_path)
    paths.ensure_directories()

    log_file = configure_logging(
        settings=settings,
        logs_dir=paths.logs_dir,
        enable_console=enable_console_logging,
    )
    logger = get_logger("core.application")
    logger.info("Bootstrapping AEGIS %s (%s)", settings.app_version, settings.phase_label)
    logger.debug("Loaded safe configuration summary: %s", settings.safe_summary())

    database = DatabaseManager(paths.database_file)
    try:
        database.initialize(
            workspace_name=settings.workspace_name,
            app_version=settings.app_version,
            active_phase=settings.phase_label,
        )
        if not database.is_initialized:
            raise InitializationError("Database reported uninitialized state after initialize().")
        recovered = database.recover_interrupted_runs()
        if any(recovered.values()):
            logger.warning("Recovered interrupted background runs: %s", recovered)
            database.record_system_event(
                level="WARNING",
                source="core.application",
                title="Recovered Interrupted Background Runs",
                detail=(
                    f"Marked interrupted runs failed on startup: "
                    f"jobs={recovered['processing_jobs']}, "
                    f"experiments={recovered['ml_experiments']}, "
                    f"cross_evals={recovered['cross_dataset_evaluations']}, "
                    f"agent_runs={recovered['agent_runs']}, "
                    f"investigations={recovered['investigations']}, "
                    f"incident_reports={recovered['incident_reports']}."
                ),
                is_demo=False,
            )
        database.record_system_event(
            level="INFO",
            source="core.application",
            title="Workstation Foundation Initialized",
            detail=(
                f"AEGIS {settings.app_version} ({settings.environment}) initialized "
                f"with SQLite store at {paths.database_file.name}."
            ),
            is_demo=False,
        )
    except Exception as exc:
        database.dispose()
        logger.exception("Application bootstrap failed during database initialization")
        raise InitializationError(f"Bootstrap failed: {exc}") from exc

    status_service = SystemStatusService(
        settings=settings,
        paths=paths,
        database=database,
        log_file=log_file,
    )
    telemetry_service = TelemetryService(database=database)
    dataset_service = DatasetService(database=database, paths=paths)
    ml_service = MLService(database=database, paths=paths)
    seed_summary = ml_service.bootstrap_builtin_models()
    if seed_summary["seeded"] or seed_summary["errors"]:
        logger.info("Built-in model seed summary: %s", seed_summary)
    model_audit = ml_service.audit_persisted_models()
    logger.debug("Model integrity audit: %s", model_audit)
    agent_service = AgentService(
        settings=settings,
        paths=paths,
        database=database,
        ml_service=ml_service,
        log_file=log_file,
    )
    threat_intel_service = ThreatIntelService(
        database=database,
        paths=paths,
        agent_service=agent_service,
    )
    threat_intel_service.ensure_default_feeds_registered()
    correlation_service = CorrelationService(
        database=database,
        paths=paths,
        threat_intel_service=threat_intel_service,
        log_file=log_file,
    )
    orchestration_service = OrchestrationService(
        settings=settings,
        database=database,
        agent_service=agent_service,
        ml_service=ml_service,
        log_file=log_file,
        correlation_service=correlation_service,
    )
    incident_service = IncidentService(database=database)
    report_service = ReportService(
        settings=settings,
        paths=paths,
        database=database,
        incident_service=incident_service,
    )
    live_monitor_service = LiveMonitorService(database=database, workspace_root=paths.root_dir)
    rules_service = DetectionRulesService(database=database)
    rules_service.ensure_builtin_rules()
    risk_service = RiskScoringService(database=database)
    asset_service = AssetInventoryService(database=database)
    logger.info("AEGIS core services ready")

    return ApplicationContext(
        settings=settings,
        paths=paths,
        database=database,
        status_service=status_service,
        telemetry_service=telemetry_service,
        dataset_service=dataset_service,
        ml_service=ml_service,
        agent_service=agent_service,
        orchestration_service=orchestration_service,
        incident_service=incident_service,
        report_service=report_service,
        threat_intel_service=threat_intel_service,
        correlation_service=correlation_service,
        live_monitor_service=live_monitor_service,
        rules_service=rules_service,
        risk_service=risk_service,
        asset_service=asset_service,
        log_file=log_file,
    )


def shutdown_application(context: ApplicationContext) -> None:
    """Gracefully stop active monitors, dispose DB connections, and log shutdown."""
    logger = get_logger("core.application")
    logger.info("Shutting down AEGIS workstation")
    try:
        context.live_monitor_service.stop_session()
    except Exception as exc:
        logger.debug("Live monitor stop on shutdown skipped: %s", exc)
    context.database.dispose()
