"""About AEGIS workstation modal dialog."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from app.ui.components.status_badge import StatusBadge
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS, FONT_DISPLAY


class AboutDialog(QDialog):
    """Displays AEGIS version, architecture summary, and active subsystem scope."""

    def __init__(self, version: str, phase_label: str, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("About AEGIS")
        self.setFixedSize(480, 300)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(14)

        top = QHBoxLayout()
        top.setSpacing(12)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(render_svg_icon("shield", COLORS["accent_cyan"], size=36).pixmap(36, 36))
        top.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        name_lbl = QLabel("AEGIS")
        name_lbl.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-size: 19px; "
            "font-weight: 700; letter-spacing: 1.4px;"
        )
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
            "AEGIS is a native Python and PySide6 desktop cybersecurity investigation "
            "workstation.\n\n"
            "Core capabilities include streaming header-only PCAP/CSV telemetry ingestion, "
            "Scikit-learn threat detection and Isolation Forest anomaly scoring with SHA-256 "
            "artifact validation, six defensive AI agents coordinated via LangGraph, optional "
            "local Ollama synthesis, and incident lifecycle management with ReportLab "
            "PDF/JSON exports."
        )
        body.setWordWrap(True)
        body.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px; line-height: 1.4;")
        layout.addWidget(body, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.setObjectName("PrimaryButton")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)
