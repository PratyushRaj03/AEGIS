"""Reusable foundation placeholder page for upcoming AEGIS intelligence modules."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.services.system_status import ModuleDescriptor
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.section_panel import GlassPanel as SectionPanel
from app.ui.components.status_badge import GlassBadge as StatusBadge
from app.ui.pages.base_page import BasePage
from app.ui.themes.dark_theme import COLORS


class ModulePlaceholderPage(BasePage):
    """Clearly marks Phase 2+ modules as planned while communicating scope and architecture."""

    def __init__(self, module: ModuleDescriptor, parent=None) -> None:
        super().__init__(parent)
        self.module = module

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(18, 16, 18, 18)
        layout.setSpacing(14)
        scroll.setWidget(container)

        # Scope notice banner
        banner = QFrame()
        banner.setObjectName("StatusStrip")
        banner_layout = QHBoxLayout(banner)
        banner_layout.setContentsMargins(14, 12, 14, 12)
        banner_layout.setSpacing(10)

        banner_layout.addWidget(StatusBadge("PLANNED MODULE", "demo"))
        banner_layout.addWidget(StatusBadge(module.planned_phase.upper(), "info"))

        notice = QLabel(
            f"{module.title} is an architectural placeholder scheduled for {module.planned_phase}. "
            "No live capture, autonomous triage, or AI agent execution runs on this screen yet."
        )
        notice.setObjectName("MutedText")
        notice.setWordWrap(True)
        banner_layout.addWidget(notice, 1)
        layout.addWidget(banner)

        # Overview panel
        overview = SectionPanel(
            f"{module.title} — Module Architecture",
            badge_text=f"SCOPE LOCKED · {module.planned_phase.upper()}",
            badge_variant="planned",
        )
        desc = QLabel(module.description)
        desc.setWordWrap(True)
        desc.setStyleSheet(f"font-size: 13px; color: {COLORS['text_primary']}; line-height: 1.4;")
        overview.body_layout.addWidget(desc)
        layout.addWidget(overview)

        # Capabilities + Stack grid
        grid = QGridLayout()
        grid.setSpacing(12)

        cap_panel = SectionPanel(
            "Planned Capabilities",
            badge_text="ROADMAP",
            badge_variant="info",
        )
        for item in module.planned_capabilities:
            row = QLabel(f"•  {item}")
            row.setWordWrap(True)
            row.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 13px;")
            cap_panel.body_layout.addWidget(row)
        cap_panel.body_layout.addStretch(1)
        grid.addWidget(cap_panel, 0, 0)

        stack_panel = SectionPanel(
            "Planned Technology Stack & Workspace",
            badge_text="INACTIVE",
            badge_variant="standby",
        )
        tech_row = QHBoxLayout()
        tech_row.setSpacing(6)
        for tech in module.future_stack:
            tech_row.addWidget(StatusBadge(tech.upper(), "info"))
        tech_row.addStretch(1)
        stack_panel.body_layout.addLayout(tech_row)

        empty_box = EmptyStateWidget(
            f"{module.title} Workspace Ready for Integration",
            (
                "UI navigation slot, theme tokens, and service boundaries are provisioned. "
                f"Backend integration is scheduled for {module.planned_phase}."
            ),
            badge_text="FOUNDATION SHELL",
            badge_variant="planned",
        )
        stack_panel.body_layout.addWidget(empty_box, 1)
        grid.addWidget(stack_panel, 0, 1)

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        layout.addLayout(grid)
        layout.addStretch(1)
