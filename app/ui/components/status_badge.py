"""Compact semantic status badge widget."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from app.ui.themes.dark_theme import COLORS

_BADGE_STYLES: dict[str, tuple[str, str, str]] = {
    "active": (COLORS["accent_emerald_dim"], COLORS["accent_emerald"], "#14533E"),
    "live": (COLORS["accent_emerald_dim"], COLORS["accent_emerald"], "#14533E"),
    "info": (COLORS["accent_blue_dim"], COLORS["accent_blue"], "#194361"),
    "standby": (COLORS["accent_amber_dim"], COLORS["accent_amber"], "#593E12"),
    "planned": ("#161D28", COLORS["text_secondary"], COLORS["border_default"]),
    "demo": (COLORS["accent_amber_dim"], COLORS["accent_amber"], "#593E12"),
    "error": (COLORS["accent_red_dim"], COLORS["accent_red"], "#642128"),
}


class StatusBadge(QLabel):
    """Crisp pill badge indicating live, standby, planned, or error states."""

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
            "border-radius: 3px;"
            "padding: 2px 7px;"
            "font-size: 10px;"
            "font-weight: 700;"
            "letter-spacing: 0.6px;"
        )
