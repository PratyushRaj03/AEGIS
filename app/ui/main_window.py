"""Primary desktop application window coordinating navigation, header, and pages."""

from __future__ import annotations

from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.config.logging_config import get_logger
from app.core.application import ApplicationContext
from app.services.system_status import ModuleDescriptor, SystemStatusSnapshot
from app.ui.components.sidebar import SidebarNav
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
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS
from app.workers.ingestion_workers import WorkerCoordinator

logger = get_logger("ui.main_window")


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
        self.setWindowIcon(render_svg_icon("shield", COLORS["accent_blue"], size=32))
        self.setMinimumSize(settings.min_window_width, settings.min_window_height)
        self.resize(settings.window_width, settings.window_height)

    def _build_layout(self) -> None:
        settings = self._context.settings

        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self.sidebar = SidebarNav(self._modules)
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

    def closeEvent(self, event: QCloseEvent) -> None:
        """Cancel and wait for active background workers before closing the window."""
        self.worker_coordinator.shutdown()
        super().closeEvent(event)

    def _show_notifications(self) -> None:
        snapshot = self._context.status_service.build_snapshot()
        db_state = "Connected" if snapshot.database_connected else "Unavailable"
        QMessageBox.information(
            self,
            "AEGIS Notifications",
            (
                "0 active autonomous alerts.\n\n"
                f"Workstation Posture ({self._context.settings.phase_label}):\n"
                f"• SQLite Store: {db_state}\n"
                f"• Rotating Logger: {snapshot.log_size_kb:.1f} KB\n"
                f"• AI Orchestration: {snapshot.ai_engine_state}"
            ),
        )

    def _show_about_dialog(self) -> None:
        dialog = AboutDialog(
            version=self._context.settings.app_version,
            phase_label=self._context.settings.phase_label,
            parent=self,
        )
        dialog.exec()
