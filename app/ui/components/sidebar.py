"""Floating translucent Liquid Glass navigation rail for AEGIS."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QPainter, QPaintEvent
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
from app.ui.components.glass import paint_glass_surface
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


class GlassSidebar(QFrame):
    """Floating Liquid Glass navigation rail with active pill glow & grouped routes."""

    navigation_requested = Signal(str)

    def __init__(
        self,
        modules: tuple[ModuleDescriptor, ...],
        *,
        app_version: str = "0.7.0",
        phase_label: str = "Phase 7",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("SidebarPanel")
        self.setFixedWidth(226)

        self._modules_by_key = {m.key: m for m in modules}
        self._buttons: dict[str, QPushButton] = {}
        self._active_key = ""

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Frosted brand emblem header
        brand_frame = QFrame()
        brand_frame.setFixedHeight(64)
        brand_frame.setStyleSheet("border-bottom: 1px solid rgba(255, 255, 255, 0.075);")
        brand_layout = QHBoxLayout(brand_frame)
        brand_layout.setContentsMargins(16, 10, 16, 10)
        brand_layout.setSpacing(10)

        logo_badge = QFrame()
        logo_badge.setFixedSize(36, 36)
        logo_badge.setStyleSheet(
            "background-color: rgba(10, 132, 255, 0.16);"
            "border: 1px solid rgba(56, 189, 248, 0.40);"
            "border-radius: 10px;"
        )
        logo_inner = QHBoxLayout(logo_badge)
        logo_inner.setContentsMargins(0, 0, 0, 0)
        logo_lbl = QLabel()
        logo_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_lbl.setPixmap(render_svg_icon("shield", COLORS["accent_cyan"], size=20).pixmap(20, 20))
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

        # Scrollable translucent module pills
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        nav_container = QWidget()
        nav_container.setStyleSheet("background: transparent;")
        nav_layout = QVBoxLayout(nav_container)
        nav_layout.setContentsMargins(10, 10, 10, 10)
        nav_layout.setSpacing(4)

        for group_title, keys in _GROUPS:
            group_lbl = QLabel(group_title)
            group_lbl.setObjectName("SectionLabel")
            group_lbl.setContentsMargins(8, 10, 6, 4)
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

        # Frosted posture footer
        footer = QFrame()
        footer.setStyleSheet("border-top: 1px solid rgba(255, 255, 255, 0.075);")
        footer_layout = QVBoxLayout(footer)
        footer_layout.setContentsMargins(16, 10, 16, 12)
        footer_layout.setSpacing(2)

        short_phase = phase_label.split("—")[0].strip().upper()
        phase_lbl = QLabel(f"{short_phase} · LIQUID GLASS")
        phase_lbl.setStyleSheet(
            f"font-size: 10px; font-weight: 700; letter-spacing: 0.7px; "
            f"color: {COLORS['accent_emerald']};"
        )
        ver_lbl = QLabel(f"v{app_version} · Local Desktop Mode")
        ver_lbl.setObjectName("MutedText")
        footer_layout.addWidget(phase_lbl)
        footer_layout.addWidget(ver_lbl)
        root_layout.addWidget(footer)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        paint_glass_surface(self, painter, radius=18.0, highlight_alpha=24)

    def _create_nav_button(self, module: ModuleDescriptor) -> QPushButton:
        suffix = "" if module.implemented else "  · Planned"
        btn = QPushButton(f"  {module.nav_label}{suffix}")
        btn.setObjectName("NavButton")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        btn.setProperty("active", "false")
        btn.setIcon(render_svg_icon(module.key, COLORS["text_secondary"], size=16))
        btn.setIconSize(QSize(16, 16))
        btn.setToolTip(module.subtitle)
        btn.clicked.connect(lambda _checked=False, k=module.key: self.navigation_requested.emit(k))
        return btn

    def set_active_module(self, module_key: str) -> None:
        """Highlight the active floating pill and tint its SVG glyph."""
        self._active_key = module_key
        for key, btn in self._buttons.items():
            is_active = key == module_key
            btn.setProperty("active", "true" if is_active else "false")
            icon_color = COLORS["accent_cyan"] if is_active else COLORS["text_secondary"]
            btn.setIcon(render_svg_icon(key, icon_color, size=16))
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def active_module_key(self) -> str:
        return self._active_key

    def module_keys(self) -> list[str]:
        return list(self._buttons.keys())


SidebarNav = GlassSidebar
