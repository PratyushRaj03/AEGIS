"""Reusable structured container panel with crisp header bar."""

from __future__ import annotations

from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from app.ui.components.status_badge import StatusBadge


class SectionPanel(QFrame):
    """Titled workstation panel housing tables, telemetry, or empty states."""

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
        self._header_layout.setContentsMargins(14, 10, 14, 10)
        self._header_layout.setSpacing(8)

        title_label = QLabel(title)
        title_label.setObjectName("PanelTitle")
        self._header_layout.addWidget(title_label)
        self._header_layout.addStretch(1)

        if badge_text:
            self._header_layout.addWidget(StatusBadge(badge_text, badge_variant))

        root_layout.addWidget(header)

        self._body = QWidget()
        self.body_layout = QVBoxLayout(self._body)
        self.body_layout.setContentsMargins(14, 12, 14, 14)
        self.body_layout.setSpacing(10)
        root_layout.addWidget(self._body, 1)

    def add_header_widget(self, widget: QWidget) -> None:
        """Add an auxiliary control (e.g. Refresh button) into the header bar."""
        self._header_layout.addWidget(widget)
