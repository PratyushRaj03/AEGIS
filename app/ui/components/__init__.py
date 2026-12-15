"""Reusable UI components for the AEGIS desktop shell."""

from app.ui.components.chart_theme import CHART_PALETTE, style_plot_widget
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.metric_card import MetricCard
from app.ui.components.section_panel import SectionPanel
from app.ui.components.sidebar import SidebarNav
from app.ui.components.status_badge import StatusBadge
from app.ui.components.toast import NotificationToast
from app.ui.components.top_header import TopHeader

__all__ = [
    "CHART_PALETTE",
    "EmptyStateWidget",
    "MetricCard",
    "NotificationToast",
    "SectionPanel",
    "SidebarNav",
    "StatusBadge",
    "TopHeader",
    "style_plot_widget",
]
