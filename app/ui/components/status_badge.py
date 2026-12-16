"""Translucent Liquid Glass capsule pill badges for telemetry & verification states."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel


class GlassBadge(QLabel):
    """Frosted pill badge indicating LIVE, ACTIVE, STANDBY, ALERT, or INFO states."""

    _STYLES: dict[str, tuple[str, str, str]] = {
        "active": ("rgba(16, 185, 129, 0.16)", "rgba(52, 211, 153, 0.45)", "#6EE7B7"),
        "live": ("rgba(16, 185, 129, 0.16)", "rgba(52, 211, 153, 0.45)", "#6EE7B7"),
        "standby": ("rgba(245, 158, 11, 0.16)", "rgba(251, 191, 36, 0.45)", "#FCD34D"),
        "planned": ("rgba(148, 163, 184, 0.12)", "rgba(148, 163, 184, 0.25)", "#CBD5E1"),
        "demo": ("rgba(245, 158, 11, 0.16)", "rgba(251, 191, 36, 0.42)", "#FCD34D"),
        "error": ("rgba(251, 113, 133, 0.18)", "rgba(251, 113, 133, 0.50)", "#FDA4AF"),
        "alert": ("rgba(251, 113, 133, 0.18)", "rgba(251, 113, 133, 0.50)", "#FDA4AF"),
        "info": ("rgba(10, 132, 255, 0.18)", "rgba(56, 189, 248, 0.45)", "#7DD3FC"),
    }

    def __init__(self, text: str, variant: str = "planned", parent=None) -> None:
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_state(text, variant)

    def set_state(self, text: str, variant: str = "planned") -> None:
        """Update pill caption and translucent semantic styling cleanly."""
        bg, border, fg = self._STYLES.get(variant, self._STYLES["planned"])
        self.setText(text)
        self.setStyleSheet(
            f"background-color: {bg};"
            f"border: 1px solid {border};"
            f"color: {fg};"
            "border-radius: 9px;"
            "padding: 2px 7px;"
            "font-size: 9.5px;"
            "font-weight: 700;"
            "letter-spacing: 0.5px;"
        )


StatusBadge = GlassBadge
