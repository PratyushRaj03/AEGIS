"""macOS-inspired translucent navigation sidebar for the AEGIS desktop workstation."""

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
    """Fixed-width left translucent navigation rail with capsule active state."""

    navigation_requested = Signal(str)

    def __init__(
        self,
        modules: tuple[ModuleDescriptor, ...],
        *,
        app_version: str = "0.7.0",
        phase_label: str = "Phase 7 · Reporting",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("SidebarPanel")
        self.setFixedWidth(236)

        self._modules_by_key = {m.key: m for m in modules}
        self._buttons: dict[str, QPushButton] = {}
        self._active_key = ""

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Brand block
        brand_frame = QFrame()
        brand_frame.setFixedHeight(58)
        brand_frame.setStyleSheet(f"border-bottom: 1px solid {COLORS['border_subtle']};")
        brand_layout = QHBoxLayout(brand_frame)
        brand_layout.setContentsMargins(16, 10, 14, 10)
        brand_layout.setSpacing(10)

        logo_badge = QFrame()
        logo_badge.setFixedSize(32, 32)
        logo_badge.setStyleSheet(
            f"background-color: {COLORS['accent_blue_dim']};"
            "border: 1px solid rgba(56, 189, 248, 72);"
            "border-radius: 9px;"
        )
        logo_inner = QHBoxLayout(logo_badge)
        logo_inner.setContentsMargins(0, 0, 0, 0)
        logo_lbl = QLabel()
        logo_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_lbl.setPixmap(render_svg_icon("shield", COLORS["accent_cyan"], size=18).pixmap(18, 18))
        logo_inner.addWidget(logo_lbl)
        brand_layout.addWidget(logo_badge)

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

        # Scrollable navigation list so smaller heights keep all 10 modules reachable
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("background: transparent;")
        scroll.viewport().setStyleSheet("background: transparent;")

        nav_container = QWidget()
        nav_container.setStyleSheet("background: transparent;")
        nav_layout = QVBoxLayout(nav_container)
        nav_layout.setContentsMargins(12, 12, 12, 12)
        nav_layout.setSpacing(3)

        for group_title, keys in _GROUPS:
            group_lbl = QLabel(group_title)
            group_lbl.setObjectName("SectionLabel")
            group_lbl.setContentsMargins(8, 10, 8, 4)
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

        # Footer posture card
        footer = QFrame()
        footer.setStyleSheet(f"border-top: 1px solid {COLORS['border_subtle']};")
        footer_layout = QVBoxLayout(footer)
        footer_layout.setContentsMargins(16, 12, 16, 12)
        footer_layout.setSpacing(3)

        phase_lbl = QLabel(phase_label.upper())
        phase_lbl.setStyleSheet(
            f"font-size: 10px; font-weight: 700; color: {COLORS['accent_emerald']}; "
            "letter-spacing: 0.6px;"
        )
        ver_lbl = QLabel(f"v{app_version} · Local Desktop")
        ver_lbl.setObjectName("MutedText")
        footer_layout.addWidget(phase_lbl)
        footer_layout.addWidget(ver_lbl)
        root_layout.addWidget(footer)

    def _create_nav_button(self, module: ModuleDescriptor) -> QPushButton:
        suffix = "" if module.implemented else " · Planned"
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
            icon_color = COLORS["accent_cyan"] if is_active else COLORS["text_secondary"]
            btn.setIcon(render_svg_icon(btn_key, icon_color, size=16))
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def module_keys(self) -> list[str]:
        """Return ordered module keys registered in the sidebar."""
        return list(self._buttons.keys())
