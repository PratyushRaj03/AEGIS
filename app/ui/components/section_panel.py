"""Reusable Apple-inspired glass container panel with crisp header bar."""

from __future__ import annotations

from PySide6.QtGui import QColor, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from app.ui.components.status_badge import StatusBadge


class SectionPanel(QFrame):
    """Titled workstation glass panel housing tables, telemetry, charts, or empty states."""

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
            self._header_layout.addWidget(StatusBadge(badge_text, badge_variant))

        root_layout.addWidget(header)

        self._body = QWidget()
        self.body_layout = QVBoxLayout(self._body)
        self.body_layout.setContentsMargins(16, 14, 16, 16)
        self.body_layout.setSpacing(12)
        root_layout.addWidget(self._body, 1)

    def paintEvent(self, event: QPaintEvent) -> None:
        """Add restrained top glass highlight matching Apple macOS surfaces."""
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        pen = QPen(QColor(255, 255, 255, 18))
        pen.setWidth(1)
        painter.setPen(pen)
        rect = self.rect()
        painter.drawLine(rect.left() + 12, rect.top() + 1, rect.right() - 12, rect.top() + 1)

    def add_header_widget(self, widget: QWidget) -> None:
        """Add an auxiliary control (e.g. Refresh or Quick Open button) into the header bar."""
        self._header_layout.addWidget(widget)

    def add_widget(self, widget: QWidget, stretch: int = 0) -> None:
        """Add a body widget to the panel's inner layout."""
        self.body_layout.addWidget(widget, stretch)

    def add_layout(self, layout, stretch: int = 0) -> None:
        """Add a nested layout to the panel's inner layout."""
        self.body_layout.addLayout(layout, stretch)
