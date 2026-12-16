"""Frosted Liquid Glass container panel with header bar and inner specular highlight."""

from __future__ import annotations

from PySide6.QtGui import QPainter, QPaintEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from app.ui.components.glass import paint_glass_surface
from app.ui.components.status_badge import GlassBadge


class GlassPanel(QFrame):
    """Layered Liquid Glass panel housing tables, telemetry, charts, or controls."""

    def __init__(
        self,
        title: str,
        *,
        badge_text: str | None = None,
        badge_variant: str = "planned",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("SectionPanel")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(0)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        header = QFrame()
        header.setObjectName("SectionHeader")
        self._header_layout = QHBoxLayout(header)
        self._header_layout.setContentsMargins(16, 11, 16, 11)
        self._header_layout.setSpacing(10)

        title_label = QLabel(title)
        title_label.setObjectName("PanelTitle")
        title_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        title_label.setMinimumWidth(0)
        self._header_layout.addWidget(title_label, 1)

        if badge_text:
            self._header_layout.addWidget(GlassBadge(badge_text, badge_variant))

        root_layout.addWidget(header)

        self._body = QWidget()
        self.body_layout = QVBoxLayout(self._body)
        self.body_layout.setContentsMargins(16, 14, 16, 16)
        self.body_layout.setSpacing(12)
        root_layout.addWidget(self._body, 1)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        paint_glass_surface(self, painter, radius=16.0, highlight_alpha=24)

    def add_header_widget(self, widget: QWidget) -> None:
        """Add an auxiliary action button or badge into the panel's header bar."""
        self._header_layout.addWidget(widget)

    def add_widget(self, widget: QWidget, stretch: int = 0) -> None:
        """Append a body widget into the panel layout."""
        self.body_layout.addWidget(widget, stretch)

    def add_layout(self, layout, stretch: int = 0) -> None:
        """Append a nested layout into the panel layout."""
        self.body_layout.addLayout(layout, stretch)


SectionPanel = GlassPanel
