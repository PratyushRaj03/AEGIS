"""Compact semantic capsule badge widget aligned with Apple dark-mode pills."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from app.ui.themes.dark_theme import COLORS

_BADGE_STYLES: dict[str, tuple[str, str, str]] = {
    "active": (COLORS["accent_emerald_dim"], "#34D399", "rgba(16, 185, 129, 72)"),
    "live": (COLORS["accent_emerald_dim"], "#34D399", "rgba(16, 185, 129, 72)"),
    "info": (COLORS["accent_blue_dim"], COLORS["accent_cyan"], "rgba(56, 189, 248, 72)"),
    "standby": (COLORS["accent_amber_dim"], "#FBBF24", "rgba(245, 158, 11, 72)"),
    "planned": ("rgba(255, 255, 255, 12)", COLORS["text_secondary"], COLORS["border_default"]),
    "demo": (COLORS["accent_amber_dim"], "#FBBF24", "rgba(245, 158, 11, 72)"),
    "error": (COLORS["accent_red_dim"], "#FF6961", "rgba(255, 69, 58, 78)"),
}


class StatusBadge(QLabel):
    """Crisp translucent pill badge indicating live, standby, planned, or error states."""

    def __init__(self, text: str, variant: str = "planned", parent=None) -> None:
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_state(text, variant)

    def set_state(self, text: str, variant: str) -> None:
        """Update badge text and semantic color palette."""
        self.setText(text)
        bg, fg, border = _BADGE_STYLES.get(variant, _BADGE_STYLES["planned"])
        self.setStyleSheet(
            f"background-color: {bg};"
            f"color: {fg};"
            f"border: 1px solid {border};"
            "border-radius: 10px;"
            "padding: 3px 9px;"
            "font-size: 10px;"
            "font-weight: 700;"
            "letter-spacing: 0.6px;"
        )
