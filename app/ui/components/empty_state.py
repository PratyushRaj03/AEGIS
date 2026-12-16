"""Frosted Liquid Glass empty-state box communicating real zero-data states honestly."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QLabel, QSizePolicy, QVBoxLayout

from app.ui.components.status_badge import GlassBadge


class EmptyStateWidget(QFrame):
    """Communicates empty, awaiting-input, or unconfigured states cleanly without fake metrics."""

    def __init__(
        self,
        title: str,
        description: str,
        *,
        badge_text: str = "NO DATA",
        badge_variant: str = "planned",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("EmptyStateBox")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.MinimumExpanding)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 22, 20, 22)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        badge = GlassBadge(badge_text, badge_variant)
        layout.addWidget(badge, 0, Qt.AlignmentFlag.AlignCenter)

        title_lbl = QLabel(title)
        title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title_lbl.setStyleSheet("font-size: 13px; font-weight: 600;")
        layout.addWidget(title_lbl)

        desc_lbl = QLabel(description)
        desc_lbl.setObjectName("MutedText")
        desc_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        desc_lbl.setWordWrap(True)
        desc_lbl.setMinimumHeight(48)
        layout.addWidget(desc_lbl)
