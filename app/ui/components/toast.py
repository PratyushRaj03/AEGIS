"""Floating Liquid Glass HUD toast notification with optional fade animation."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt, QTimer
from PySide6.QtGui import QPainter, QPaintEvent
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
)

from app.ui.components.glass import GlassButton, paint_glass_surface
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS, prefers_reduced_motion


class GlassNotification(QFrame):
    """Non-blocking translucent floating notification honoring reduced-motion settings."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("ToastNotification")
        self.setMinimumWidth(330)
        self.setMaximumWidth(450)
        self.hide()

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(render_svg_icon("bell", COLORS["accent_cyan"], size=18).pixmap(18, 18))
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignTop)
        layout.addWidget(icon_lbl)

        text_col = QVBoxLayout()
        text_col.setSpacing(3)
        self._title = QLabel("")
        self._title.setObjectName("PanelTitle")
        self._body = QLabel("")
        self._body.setObjectName("MutedText")
        self._body.setWordWrap(True)
        text_col.addWidget(self._title)
        text_col.addWidget(self._body)
        layout.addLayout(text_col, 1)

        close_btn = GlassButton("Dismiss", variant="glass")
        close_btn.clicked.connect(self.dismiss)
        layout.addWidget(close_btn, 0, Qt.AlignmentFlag.AlignTop)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.dismiss)

        self._opacity = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._opacity)
        self._fade_anim = QPropertyAnimation(self._opacity, b"opacity", self)
        self._fade_anim.setDuration(180)
        self._fade_anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        paint_glass_surface(
            self,
            painter,
            radius=16.0,
            highlight_alpha=36,
            accent_hex=COLORS["accent_cyan"],
        )

    def show_message(self, title: str, message: str, *, duration_ms: int = 5000) -> None:
        """Display toast cleanly in the top-right corner of its parent window."""
        self._title.setText(title)
        self._body.setText(message)
        self.adjustSize()
        self._reposition()
        self.raise_()
        self._opacity.setOpacity(1.0)
        self.show()

        if not prefers_reduced_motion():
            self._fade_anim.stop()
            self._fade_anim.setStartValue(0.25)
            self._fade_anim.setEndValue(1.0)
            self._fade_anim.start()

        self._timer.start(max(1500, duration_ms))

    def dismiss(self) -> None:
        """Stop timer and hide toast cleanly."""
        self._timer.stop()
        self._fade_anim.stop()
        self.hide()

    def _reposition(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        x = max(16, parent.width() - self.width() - 24)
        self.move(x, 84)


NotificationToast = GlassNotification
