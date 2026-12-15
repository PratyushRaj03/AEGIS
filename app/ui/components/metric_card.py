"""Apple-inspired translucent glass KPI card with top specular hairline."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QMouseEvent, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout

from app.ui.components.status_badge import StatusBadge
from app.ui.themes.dark_theme import COLORS, FONT_DISPLAY


class MetricCard(QFrame):
    """Refined workstation KPI card with native specular glass edge and semantic state."""

    clicked = Signal()

    def __init__(
        self,
        title: str,
        value: str,
        detail: str,
        *,
        state: str = "planned",
        is_demo: bool = False,
        clickable: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._clickable = clickable
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setObjectName("MetricCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(0)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(6)

        self._title_label = QLabel(title.upper())
        self._title_label.setObjectName("SectionLabel")
        self._title_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        top_row.addWidget(self._title_label, 1)

        badge_text = "DEMO" if is_demo else "LIVE"
        badge_variant = "demo" if is_demo else "live"
        self._badge = StatusBadge(badge_text, badge_variant)
        if is_demo:
            self._badge.setToolTip("Placeholder indicator — awaiting module integration")
        top_row.addWidget(self._badge)
        layout.addLayout(top_row)

        self._value_label = QLabel(value)
        self._value_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._value_label.setMinimumWidth(0)
        self._value_label.setStyleSheet(
            f"font-family: {FONT_DISPLAY};"
            f"font-size: 18px;"
            f"font-weight: 700;"
            f"letter-spacing: -0.3px;"
            f"color: {self._value_color(state)};"
        )
        layout.addWidget(self._value_label)

        self._detail_label = QLabel(detail)
        self._detail_label.setObjectName("MutedText")
        self._detail_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._detail_label.setMinimumWidth(0)
        self._detail_label.setWordWrap(True)
        layout.addWidget(self._detail_label)

    def paintEvent(self, event: QPaintEvent) -> None:
        """Render frame plus a subtle top inner glass highlight."""
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        pen = QPen(QColor(255, 255, 255, 22))
        pen.setWidth(1)
        painter.setPen(pen)
        rect = self.rect()
        painter.drawLine(rect.left() + 10, rect.top() + 1, rect.right() - 10, rect.top() + 1)

    @staticmethod
    def _value_color(state: str) -> str:
        mapping = {
            "active": "#34D399",
            "info": COLORS["accent_cyan"],
            "standby": "#FBBF24",
            "error": COLORS["accent_red"],
            "planned": COLORS["text_primary"],
        }
        return mapping.get(state, COLORS["text_primary"])

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if self._clickable and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

    def update_data(
        self,
        value: str,
        detail: str,
        *,
        state: str = "active",
        is_demo: bool = False,
    ) -> None:
        """Refresh displayed telemetry without reconstructing the widget."""
        self._value_label.setText(value)
        self._value_label.setStyleSheet(
            f"font-family: {FONT_DISPLAY};"
            f"font-size: 19px;"
            f"font-weight: 700;"
            f"letter-spacing: -0.3px;"
            f"color: {self._value_color(state)};"
        )
        self._detail_label.setText(detail)
        if is_demo:
            self._badge.set_state("DEMO", "demo")
            self._badge.setToolTip("Placeholder indicator — awaiting module integration")
        else:
            self._badge.set_state("LIVE", "live")
            self._badge.setToolTip("Verified local telemetry")
