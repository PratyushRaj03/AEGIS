"""Liquid Glass KPI summary card with specular highlight rim & optional drill-down."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QMouseEvent, QPainter, QPaintEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout

from app.ui.components.glass import paint_glass_surface
from app.ui.components.status_badge import GlassBadge
from app.ui.themes.dark_theme import COLORS, FONT_DISPLAY


class GlassCard(QFrame):
    """Layered translucent KPI card with specular glass highlight and live/standby badge."""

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
        self.setObjectName("MetricCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(0)
        self._clickable = clickable
        self._state = state
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(6)

        self._title_label = QLabel(title.upper())
        self._title_label.setObjectName("SectionLabel")
        self._title_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._title_label.setMinimumWidth(0)
        top_row.addWidget(self._title_label, 1)

        badge_text = "DEMO" if is_demo else "LIVE"
        badge_variant = "demo" if is_demo else "live"
        self._badge = GlassBadge(badge_text, badge_variant)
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
        super().paintEvent(event)
        painter = QPainter(self)
        accent = (
            self._value_color(self._state) if self._state in ("error", "active") else None
        )
        paint_glass_surface(
            self,
            painter,
            radius=14.0,
            highlight_alpha=26,
            accent_hex=accent,
        )

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if self._clickable and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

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

    def update_data(
        self,
        value: str,
        detail: str,
        *,
        state: str = "active",
        is_demo: bool = False,
    ) -> None:
        """Refresh displayed telemetry without reconstructing the glass card."""
        self._state = state
        self._value_label.setText(value)
        self._value_label.setStyleSheet(
            f"font-family: {FONT_DISPLAY};"
            f"font-size: 18px;"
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
        self.update()


MetricCard = GlassCard
