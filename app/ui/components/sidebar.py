"""Left navigation sidebar for the AEGIS desktop workstation."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.services.system_status import ModuleDescriptor
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS

_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("OPERATIONS", ("command_center", "network_monitor", "threat_detection", "investigation_lab")),
    (
        "INTELLIGENCE & AI",
        ("threat_intelligence", "ai_agents", "incident_reports", "model_laboratory"),
    ),
    ("SYSTEM", ("system_logs", "settings")),
)


class SidebarNav(QFrame):
    """Fixed-width left navigation rail with active indicator and grouped modules."""

    navigation_requested = Signal(str)

    def __init__(self, modules: tuple[ModuleDescriptor, ...], parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("SidebarPanel")
        self.setFixedWidth(224)

        self._modules_by_key = {m.key: m for m in modules}
        self._buttons: dict[str, QPushButton] = {}
        self._active_key = ""

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Brand block
        brand_frame = QFrame()
        brand_frame.setFixedHeight(60)
        brand_frame.setStyleSheet(f"border-bottom: 1px solid {COLORS['border_subtle']};")
        brand_layout = QHBoxLayout(brand_frame)
        brand_layout.setContentsMargins(14, 10, 14, 10)
        brand_layout.setSpacing(10)

        logo_lbl = QLabel()
        logo_lbl.setPixmap(render_svg_icon("shield", COLORS["accent_blue"], size=24).pixmap(24, 24))
        brand_layout.addWidget(logo_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        brand_title = QLabel("AEGIS")
        brand_title.setObjectName("BrandTitle")
        brand_tag = QLabel("CYBER WORKSTATION")
        brand_tag.setObjectName("BrandTag")
        title_col.addWidget(brand_title)
        title_col.addWidget(brand_tag)
        brand_layout.addLayout(title_col)
        brand_layout.addStretch(1)

        root_layout.addWidget(brand_frame)

        # Scrollable navigation list so smaller heights still allow accessing all 10 modules
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        nav_container = QWidget()
        nav_layout = QVBoxLayout(nav_container)
        nav_layout.setContentsMargins(10, 12, 10, 12)
        nav_layout.setSpacing(4)

        for group_title, keys in _GROUPS:
            group_lbl = QLabel(group_title)
            group_lbl.setObjectName("SectionLabel")
            group_lbl.setContentsMargins(6, 8, 6, 4)
            nav_layout.addWidget(group_lbl)

            for key in keys:
                module = self._modules_by_key.get(key)
                if module is None:
                    continue
                btn = self._create_nav_button(module)
                self._buttons[key] = btn
                nav_layout.addWidget(btn)

        nav_layout.addStretch(1)
        scroll.setWidget(nav_container)
        root_layout.addWidget(scroll, 1)

        # Footer posture bar
        footer = QFrame()
        footer.setStyleSheet(f"border-top: 1px solid {COLORS['border_subtle']};")
        footer_layout = QVBoxLayout(footer)
        footer_layout.setContentsMargins(14, 10, 14, 10)
        footer_layout.setSpacing(2)

        phase_lbl = QLabel("PHASE 2 · TELEMETRY ACTIVE")
        phase_lbl.setStyleSheet(
            f"font-size: 10px; font-weight: 700; color: {COLORS['accent_emerald']};"
        )
        ver_lbl = QLabel("v0.2.0 · Local Desktop Mode")
        ver_lbl.setObjectName("MutedText")
        footer_layout.addWidget(phase_lbl)
        footer_layout.addWidget(ver_lbl)
        root_layout.addWidget(footer)

    def _create_nav_button(self, module: ModuleDescriptor) -> QPushButton:
        suffix = "" if module.implemented else "  · Planned"
        btn = QPushButton(f"  {module.nav_label}{suffix}")
        btn.setObjectName("NavButton")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setProperty("active", False)
        btn.setIcon(render_svg_icon(module.key, COLORS["text_secondary"], size=16))
        btn.setIconSize(QSize(16, 16))
        btn.setToolTip(f"{module.title} ({module.planned_phase})")
        btn.clicked.connect(lambda _checked=False, k=module.key: self.navigation_requested.emit(k))
        return btn

    def set_active_module(self, key: str) -> None:
        """Update button active styling and icon tint for the selected module."""
        self._active_key = key
        for btn_key, btn in self._buttons.items():
            is_active = btn_key == key
            btn.setProperty("active", is_active)
            icon_color = COLORS["accent_blue"] if is_active else COLORS["text_secondary"]
            btn.setIcon(render_svg_icon(btn_key, icon_color, size=16))
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def module_keys(self) -> list[str]:
        """Return ordered module keys registered in the sidebar."""
        return list(self._buttons.keys())
