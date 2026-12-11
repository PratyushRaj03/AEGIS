"""Page widgets for the AEGIS workstation."""

from app.ui.pages.base_page import BasePage
from app.ui.pages.command_center import CommandCenterPage
from app.ui.pages.module_placeholder import ModulePlaceholderPage
from app.ui.pages.network_monitor_page import NetworkMonitorPage
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.system_logs_page import SystemLogsPage

__all__ = [
    "BasePage",
    "CommandCenterPage",
    "ModulePlaceholderPage",
    "NetworkMonitorPage",
    "SettingsPage",
    "SystemLogsPage",
]
