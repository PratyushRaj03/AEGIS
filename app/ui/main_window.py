"""Primary desktop application window coordinating navigation, header, and pages."""

from __future__ import annotations

from PySide6.QtGui import QCloseEvent, QColor, QPainter, QPaintEvent, QRadialGradient, QResizeEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.config.logging_config import get_logger
from app.core.application import ApplicationContext
from app.services.system_status import ModuleDescriptor, SystemStatusSnapshot
from app.ui.components.sidebar import SidebarNav
from app.ui.components.toast import NotificationToast
from app.ui.components.top_header import TopHeader
from app.ui.dialogs.about_dialog import AboutDialog
from app.ui.pages.ai_agents_page import AIAgentsPage
from app.ui.pages.base_page import BasePage
from app.ui.pages.command_center import CommandCenterPage
from app.ui.pages.incident_reports_page import IncidentReportsPage
from app.ui.pages.investigation_lab_page import InvestigationLabPage
from app.ui.pages.model_laboratory_page import ModelLaboratoryPage
from app.ui.pages.module_placeholder import ModulePlaceholderPage
from app.ui.pages.network_monitor_page import NetworkMonitorPage
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.system_logs_page import SystemLogsPage
from app.ui.pages.threat_detection_page import ThreatDetectionPage
from app.ui.pages.threat_intelligence_page import ThreatIntelligencePage
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS
from app.workers.ingestion_workers import WorkerCoordinator

logger = get_logger("ui.main_window")


class _AmbientRootWidget(QWidget):
    """Deep obsidian-charcoal desktop canvas with restrained macOS-style ambient depth."""

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = self.rect()
        painter.fillRect(rect, QColor(COLORS["bg_window"]))

        top_glow = QRadialGradient(rect.width() * 0.25, 0, max(360, int(rect.width() * 0.55)))
        top_glow.setColorAt(0.0, QColor(10, 132, 255, 18))
        top_glow.setColorAt(0.6, QColor(56, 189, 248, 6))
        top_glow.setColorAt(1.0, QColor(9, 12, 16, 0))
        painter.fillRect(rect, top_glow)

        corner_glow = QRadialGradient(
            rect.width() * 0.88, rect.height() * 0.85, max(320, int(rect.width() * 0.45))
        )
        corner_glow.setColorAt(0.0, QColor(16, 185, 129, 10))
        corner_glow.setColorAt(1.0, QColor(9, 12, 16, 0))
        painter.fillRect(rect, corner_glow)
        super().paintEvent(event)


class MainWindow(QMainWindow):
    """Main desktop shell for AEGIS integrating sidebar navigation and page views."""

    def __init__(self, context: ApplicationContext, parent=None) -> None:
        super().__init__(parent)
        self._context = context
        self.worker_coordinator = WorkerCoordinator(self)
        self._modules: tuple[ModuleDescriptor, ...] = context.status_service.list_modules()
        self._modules_by_key: dict[str, ModuleDescriptor] = {m.key: m for m in self._modules}
        self._pages: dict[str, BasePage] = {}
        self._current_key = ""

        self._configure_window()
        self._build_layout()
        self.refresh_status()
        self.navigate_to("command_center")

    def _configure_window(self) -> None:
        settings = self._context.settings
        self.setWindowTitle(f"{settings.app_name} — {settings.app_subtitle}")
        self.setWindowIcon(render_svg_icon("shield", COLORS["accent_cyan"], size=32))
        self.setMinimumSize(settings.min_window_width, settings.min_window_height)
        self.resize(settings.window_width, settings.window_height)

    def _build_layout(self) -> None:
        settings = self._context.settings

        root = _AmbientRootWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self.sidebar = SidebarNav(
            self._modules,
            app_version=settings.app_version,
            phase_label=settings.phase_label,
        )
        self.sidebar.navigation_requested.connect(self.navigate_to)
        root_layout.addWidget(self.sidebar)

        right_container = QWidget()
        right_layout = QVBoxLayout(right_container)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        self.top_header = TopHeader(
            workspace_name=settings.workspace_name,
            operator_name=settings.operator_name,
        )
        self.top_header.notifications_clicked.connect(self._show_notifications)
        self.top_header.settings_clicked.connect(lambda: self.navigate_to("settings"))
        right_layout.addWidget(self.top_header)

        self.stack = QStackedWidget()
        right_layout.addWidget(self.stack, 1)

        root_layout.addWidget(right_container, 1)
        self.setCentralWidget(root)

        self.toast = NotificationToast(self)

        self._register_pages()

    def _register_pages(self) -> None:
        for module in self._modules:
            page = self._create_page_for_module(module)
            self._pages[module.key] = page
            self.stack.addWidget(page)

    def _create_page_for_module(self, module: ModuleDescriptor) -> BasePage:
        if module.key == "command_center":
            page = CommandCenterPage()
            page.refresh_requested.connect(self.refresh_status)
            page.open_module_requested.connect(self.navigate_to)
            return page
        if module.key == "network_monitor":
            page = NetworkMonitorPage(
                self._context.telemetry_service,
                self._context.dataset_service,
                self.worker_coordinator,
                ml_service=self._context.ml_service,
            )
            page.telemetry_updated.connect(self.refresh_status)
            return page
        if module.key == "threat_detection":
            page = ThreatDetectionPage(
                self._context.ml_service,
                self._context.incident_service,
                self.worker_coordinator,
            )
            page.detections_updated.connect(self.refresh_status)
            page.investigate_detection_requested.connect(self._handoff_detection_to_lab)
            page.incident_created_or_linked.connect(self._handoff_to_incident_page)
            return page
        if module.key == "threat_intelligence":
            page = ThreatIntelligencePage(
                self._context.threat_intel_service,
                self._context.incident_service,
                self.worker_coordinator,
                default_external_enabled=self._context.settings.threat_intel_external_enabled,
                default_external_url=self._context.settings.threat_intel_external_url,
            )
            page.intelligence_updated.connect(self.refresh_status)
            page.send_to_agent_requested.connect(self._handoff_indicator_to_agent)
            page.send_to_investigation_requested.connect(self._handoff_indicator_to_lab)
            page.incident_linked.connect(self._handoff_to_incident_page)
            return page
        if module.key == "investigation_lab":
            page = InvestigationLabPage(
                self._context.orchestration_service,
                self.worker_coordinator,
                ml_service=self._context.ml_service,
                incident_service=self._context.incident_service,
            )
            page.investigation_updated.connect(self.refresh_status)
            page.incident_created.connect(self.refresh_status)
            return page
        if module.key == "ai_agents":
            page = AIAgentsPage(
                self._context.agent_service,
                self.worker_coordinator,
            )
            page.agents_updated.connect(self.refresh_status)
            return page
        if module.key == "incident_reports":
            page = IncidentReportsPage(
                self._context.incident_service,
                self._context.report_service,
                self._context.orchestration_service,
                self.worker_coordinator,
            )
            page.incidents_updated.connect(self.refresh_status)
            return page
        if module.key == "model_laboratory":
            page = ModelLaboratoryPage(
                self._context.ml_service,
                self.worker_coordinator,
            )
            page.models_updated.connect(self.refresh_status)
            return page
        if module.key == "system_logs":
            return SystemLogsPage(self._context.status_service)
        if module.key == "settings":
            page = SettingsPage(self._context.settings)
            page.about_requested.connect(self._show_about_dialog)
            return page
        return ModulePlaceholderPage(module)

    def navigate_to(self, module_key: str) -> bool:
        """Switch the active stacked page and synchronize sidebar and header state."""
        page = self._pages.get(module_key)
        module = self._modules_by_key.get(module_key)
        if page is None or module is None:
            logger.warning("Ignored navigation request for unknown module key: %s", module_key)
            return False

        self.stack.setCurrentWidget(page)
        self.sidebar.set_active_module(module_key)
        self.top_header.set_page_info(module.title, module.subtitle)
        self._current_key = module_key

        snapshot = self._context.status_service.build_snapshot()
        page.refresh(snapshot)
        logger.debug("Navigated to module '%s'", module_key)
        return True

    def refresh_status(self) -> SystemStatusSnapshot:
        """Refresh global header indicators and active page data."""
        snapshot = self._context.status_service.build_snapshot()
        self.top_header.update_status(
            db_connected=snapshot.database_connected,
            ai_state=snapshot.ai_engine_state,
            open_incidents=int(snapshot.threat_summary.get("open_incidents", 0)),
        )
        active_page = self._pages.get(self._current_key)
        if active_page is not None:
            active_page.refresh(snapshot)
        return snapshot

    def current_module_key(self) -> str:
        """Return the currently active navigation module key."""
        return self._current_key

    def page_count(self) -> int:
        """Return the total number of registered stacked pages."""
        return self.stack.count()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        if self.toast.isVisible():
            self.toast._reposition()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Cancel and wait for active background workers before closing the window."""
        self.worker_coordinator.shutdown()
        super().closeEvent(event)

    def _show_notifications(self) -> None:
        snapshot = self._context.status_service.build_snapshot()
        db_state = "Connected" if snapshot.database_connected else "Unavailable"
        open_cases = int(snapshot.threat_summary.get("open_incidents", 0))
        suspicious = int(snapshot.threat_summary.get("suspicious_predictions", 0))
        validated = int(snapshot.ml_summary.get("validated_models", 0))
        self.toast.show_message(
            f"AEGIS Alerts ({open_cases} Open)",
            (
                f"SQLite Store: {db_state}  ·  Log: {snapshot.log_size_kb:.1f} KB\n"
                f"Validated ML Models: {validated}  ·  Flagged Flows: {suspicious:,}\n"
                f"Open Incidents: {open_cases}  ·  AI Orchestration: {snapshot.ai_engine_state}"
            ),
        )

    def _show_about_dialog(self) -> None:
        dialog = AboutDialog(
            version=self._context.settings.app_version,
            phase_label=self._context.settings.phase_label,
            parent=self,
        )
        dialog.exec()

    def _handoff_detection_to_lab(self, spec: dict) -> None:
        lab = self._pages.get("investigation_lab")
        if isinstance(lab, InvestigationLabPage):
            lab.prefill_investigation(
                title=spec.get("title"),
                request_type=spec.get("request_type", "ml_threat_audit"),
                focus_indicator=spec.get("focus_indicator", ""),
                model_id=spec.get("model_id"),
            )
        self.navigate_to("investigation_lab")

    def _handoff_indicator_to_agent(self, indicator: str) -> None:
        agents_page = self._pages.get("ai_agents")
        if isinstance(agents_page, AIAgentsPage) and indicator:
            agents_page.select_and_prefill_agent(
                "threat_intelligence",
                {"indicators": [indicator], "include_flow_endpoints": False},
            )
        self.navigate_to("ai_agents")

    def _handoff_indicator_to_lab(self, indicator: str) -> None:
        lab = self._pages.get("investigation_lab")
        if isinstance(lab, InvestigationLabPage) and indicator:
            lab.prefill_investigation(
                title=f"IOC Investigation: {indicator}",
                request_type="ioc_enrichment",
                focus_indicator=indicator,
            )
        self.navigate_to("investigation_lab")

    def _handoff_to_incident_page(self, incident_id: int) -> None:
        inc_page = self._pages.get("incident_reports")
        self.navigate_to("incident_reports")
        if isinstance(inc_page, IncidentReportsPage):
            inc_page.reload_incidents(focus_incident_id=incident_id)
