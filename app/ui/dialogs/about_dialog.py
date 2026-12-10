"""About AEGIS workstation modal dialog."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from app.ui.components.status_badge import StatusBadge
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS


class AboutDialog(QDialog):
    """Displays AEGIS version, architecture summary, and Phase 1 scope."""

    def __init__(self, version: str, phase_label: str, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("About AEGIS")
        self.setFixedSize(460, 290)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        top = QHBoxLayout()
        top.setSpacing(12)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(render_svg_icon("shield", COLORS["accent_blue"], size=36).pixmap(36, 36))
        top.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        name_lbl = QLabel("AEGIS")
        name_lbl.setStyleSheet("font-size: 18px; font-weight: 700; letter-spacing: 1.5px;")
        sub_lbl = QLabel("Autonomous Cyber Threat Investigation System")
        sub_lbl.setObjectName("MutedText")
        title_col.addWidget(name_lbl)
        title_col.addWidget(sub_lbl)
        top.addLayout(title_col)
        top.addStretch(1)
        layout.addLayout(top)

        badges = QHBoxLayout()
        badges.setSpacing(8)
        badges.addWidget(StatusBadge(f"VERSION {version}", "info"))
        badges.addWidget(StatusBadge(phase_label.upper(), "active"))
        badges.addStretch(1)
        layout.addLayout(badges)

        body = QLabel(
            "AEGIS is a native Python and PySide6 desktop cybersecurity workstation. "
            "Phase 1 establishes the modular desktop shell, dark workstation theme, "
            "Pydantic configuration validation, rotating redacted logging, and local "
            "SQLite metadata persistence.\n\n"
            "Machine learning models, Scapy packet analysis, LangGraph orchestration, "
            "and local Ollama LLM integration are reserved for upcoming phases."
        )
        body.setWordWrap(True)
        body.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px;")
        layout.addWidget(body, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.setObjectName("ActionButton")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)
