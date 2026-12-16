"""About AEGIS workstation Liquid Glass modal dialog."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel

from app.ui.components.glass import GlassButton, GlassDialog
from app.ui.components.status_badge import GlassBadge
from app.ui.themes.dark_theme import COLORS


class AboutDialog(GlassDialog):
    """Displays AEGIS version, Phase 1–7 architecture scope, and Liquid Glass UI overview."""

    def __init__(self, version: str, phase_label: str, parent=None) -> None:
        super().__init__(
            "AEGIS Workstation",
            subtitle="Autonomous Cyber Threat Investigation System · Native Desktop Edition",
            icon_name="shield",
            parent=parent,
        )
        self.setWindowTitle("About AEGIS")
        self.setFixedSize(500, 340)

        badges = QHBoxLayout()
        badges.setSpacing(8)
        short_phase = phase_label.split("—")[0].strip().upper()
        badges.addWidget(GlassBadge(f"VERSION {version}", "info"))
        badges.addWidget(GlassBadge(f"{short_phase} · ACTIVE", "active"))
        badges.addWidget(GlassBadge("LIQUID GLASS UI", "live"))
        badges.addStretch(1)
        self.body_layout.addLayout(badges)

        body = QLabel(
            "AEGIS is an autonomous, offline-first native Python & PySide6 cybersecurity "
            "investigation workstation engineered for Windows desktop security operations.\n\n"
            "Core Capabilities (Phases 1–7):\n"
            "• Scapy PCAP / PCAPNG ingestion & CICIDS2017 / UNSW-NB15 dataset normalization\n"
            "• SHA-256 checksum-verified ML training, cross-dataset audit & inference\n"
            "• Six defensive AI agents orchestrated via bounded LangGraph StateGraph\n"
            "• Offline-first Threat Intelligence catalog & RFC1918 privacy protection\n"
            "• Suspected vs Confirmed Incident Lifecycle & ReportLab PDF / JSON exports"
        )
        body.setWordWrap(True)
        body.setStyleSheet(
            f"color: {COLORS['text_secondary']}; font-size: 12px; line-height: 1.45;"
        )
        self.body_layout.addWidget(body, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        close_btn = GlassButton("Close", variant="primary", icon_name="check")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        self.body_layout.addLayout(btn_row)
