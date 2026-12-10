"""Compact workstation telemetry metric card."""

from __future__ import annotations

from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout

from app.ui.components.status_badge import StatusBadge
from app.ui.themes.dark_theme import COLORS


class MetricCard(QFrame):
    """High-density KPI card distinguishing live metrics from Phase 2+ placeholders."""

    def __init__(
        self,
        title: str,
        value: str,
        detail: str,
        *,
        state: str = "planned",
        is_demo: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("MetricCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(0)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(5)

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
            self._badge.setToolTip("Placeholder indicator — scheduled for Phase 2+")
        top_row.addWidget(self._badge)
        layout.addLayout(top_row)

        self._value_label = QLabel(value)
        self._value_label.setStyleSheet(
            f"font-size: 16px; font-weight: 700; color: {self._value_color(state)};"
        )
        layout.addWidget(self._value_label)

        self._detail_label = QLabel(detail)
        self._detail_label.setObjectName("MutedText")
        self._detail_label.setWordWrap(True)
        layout.addWidget(self._detail_label)

    @staticmethod
    def _value_color(state: str) -> str:
        mapping = {
            "active": COLORS["accent_emerald"],
            "standby": COLORS["accent_amber"],
            "error": COLORS["accent_red"],
            "planned": COLORS["text_primary"],
        }
        return mapping.get(state, COLORS["text_primary"])

    def update_data(self, value: str, detail: str, *, state: str, is_demo: bool) -> None:
        """Refresh displayed telemetry without reconstructing the widget."""
        self._value_label.setText(value)
        self._value_label.setStyleSheet(
            f"font-size: 16px; font-weight: 700; color: {self._value_color(state)};"
        )
        self._detail_label.setText(detail)
        if is_demo:
            self._badge.set_state("DEMO", "demo")
            self._badge.setToolTip("Placeholder indicator — scheduled for Phase 2+")
        else:
            self._badge.set_state("LIVE", "live")
            self._badge.setToolTip("Verified local telemetry")
