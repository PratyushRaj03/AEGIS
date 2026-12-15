"""Non-blocking floating Apple-inspired notification banner / toast widget."""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS


class NotificationToast(QFrame):
    """Subtle top-right HUD notification banner anchored cleanly inside the window."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("NotificationToast")
        self.setFixedWidth(368)
        self.hide()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)

        header = QHBoxLayout()
        header.setSpacing(8)
        self._icon = QLabel()
        self._icon.setPixmap(render_svg_icon("bell", COLORS["accent_cyan"], size=16).pixmap(16, 16))
        header.addWidget(self._icon)

        self._title = QLabel("Workstation Status")
        self._title.setObjectName("PanelTitle")
        header.addWidget(self._title, 1)

        close_btn = QPushButton("Dismiss")
        close_btn.setObjectName("HeaderIconButton")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self.dismiss)
        header.addWidget(close_btn)
        layout.addLayout(header)

        self._body = QLabel("")
        self._body.setObjectName("MutedText")
        self._body.setWordWrap(True)
        layout.addWidget(self._body)

        self._auto_hide = QTimer(self)
        self._auto_hide.setSingleShot(True)
        self._auto_hide.setInterval(5500)
        self._auto_hide.timeout.connect(self.dismiss)

    def show_message(self, title: str, message: str, *, auto_hide_ms: int = 5500) -> None:
        """Display toast anchored near the top-right edge of the parent window."""
        self._title.setText(title)
        self._body.setText(message)
        self.adjustSize()
        self._reposition()
        self.show()
        self.raise_()
        self._auto_hide.start(auto_hide_ms)

    def dismiss(self) -> None:
        """Hide toast immediately."""
        self._auto_hide.stop()
        self.hide()

    def _reposition(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        margin_x = 22
        margin_y = 66
        self.move(max(12, parent.width() - self.width() - margin_x), margin_y)
