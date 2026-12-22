"""Workstation Liquid Glass settings, accessibility, and configuration page."""

from __future__ import annotations

import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QScrollArea,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.config.settings import AppSettings
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.glass import GlassButton, GlassTable, GlassToggle
from app.ui.components.section_panel import GlassPanel
from app.ui.components.status_badge import GlassBadge
from app.ui.pages.base_page import BasePage
from app.ui.themes.dark_theme import prefers_reduced_motion


class SettingsPage(BasePage):
    """Configuration inspection, accessibility preferences, and AI endpoint posture view."""

    about_requested = Signal()
    reduced_motion_changed = Signal(bool)

    def __init__(self, settings: AppSettings, parent=None) -> None:
        super().__init__(parent)
        self._settings = settings

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(14, 10, 14, 16)
        layout.setSpacing(14)
        scroll.setWidget(container)

        # Appearance & Accessibility Liquid Glass controls
        ux_panel = GlassPanel(
            "Liquid Glass Interface & Accessibility",
            badge_text="ACCESSIBILITY",
            badge_variant="active",
        )
        ux_row = QHBoxLayout()
        ux_row.setSpacing(12)

        self._reduced_motion_toggle = GlassToggle(
            "Reduced Motion (Disable page cross-fades & animated switches)",
            checked=prefers_reduced_motion(settings),
        )
        self._reduced_motion_toggle.toggled.connect(self._on_reduced_motion_toggled)
        ux_row.addWidget(self._reduced_motion_toggle)
        ux_row.addStretch(1)

        ux_note = QLabel(
            "Also honors AEGIS_REDUCED_MOTION=1 for accessibility & low-power devices."
        )
        ux_note.setObjectName("MutedText")
        ux_note.setWordWrap(True)
        ux_row.addWidget(ux_note)
        ux_panel.body_layout.addLayout(ux_row)
        layout.addWidget(ux_panel)

        # Runtime configuration table
        cfg_panel = GlassPanel(
            "Validated Workstation Configuration (Redacted)",
            badge_text="PYDANTIC · READ-ONLY",
            badge_variant="live",
        )
        self._config_table = GlassTable(0, 2, headers=["Setting Key", "Active Value"])
        self._config_table.setMinimumHeight(250)
        c_header = self._config_table.horizontalHeader()
        c_header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        c_header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        cfg_panel.body_layout.addWidget(self._config_table)
        layout.addWidget(cfg_panel)

        # Local AI & Intelligence service endpoints
        ai_panel = GlassPanel(
            "Local AI & Threat Intelligence Posture",
            badge_text="OFFLINE-FIRST",
            badge_variant="info",
        )
        ai_table = GlassTable(3, 3, headers=["Service", "Configured Endpoint", "Current State"])
        ai_table.setMinimumHeight(124)
        ai_table.setMaximumHeight(150)
        llm_state = (
            f"ENABLED ({settings.ollama_model})"
            if settings.llm_enabled
            else "STANDBY (Deterministic Agent Fallback Active)"
        )
        ti_state = (
            "ENABLED (Opt-In External)"
            if settings.threat_intel_external_enabled
            else "OFFLINE ONLY (Private IPs Protected)"
        )
        from app.core.security import redact_url_for_display

        rows = [
            (
                "Ollama Local LLM Runtime",
                redact_url_for_display(settings.ollama_base_url),
                llm_state,
            ),
            (
                "Threat Intelligence HTTP Adapter",
                redact_url_for_display(settings.threat_intel_external_url)
                or "Local Offline Catalog Only",
                ti_state,
            ),
            ("LangGraph Investigation Guardrails", "In-Process StateGraph", (
                f"ACTIVE (Max {settings.max_investigation_steps} steps, "
                f"{settings.investigation_timeout_sec}s timeout)"
            )),
        ]
        for idx, (svc, endpoint, state) in enumerate(rows):
            ai_table.setItem(idx, 0, QTableWidgetItem(svc))
            ai_table.setItem(idx, 1, QTableWidgetItem(endpoint))
            ai_table.setItem(idx, 2, QTableWidgetItem(state))

        a_header = ai_table.horizontalHeader()
        a_header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        a_header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        a_header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        ai_panel.body_layout.addWidget(ai_table)
        layout.addWidget(ai_panel)

        # Footer action row
        footer = QHBoxLayout()
        footer.addWidget(GlassBadge("SECRETS NEVER EXPOSED IN UI OR LOGS", "info"))
        footer.addStretch(1)

        about_btn = GlassButton(
            "About AEGIS Workstation",
            variant="primary",
            icon_name="shield",
        )
        about_btn.clicked.connect(self.about_requested.emit)
        footer.addWidget(about_btn)

        layout.addLayout(footer)
        layout.addStretch(1)

    def _on_reduced_motion_toggled(self, enabled: bool) -> None:
        os.environ["AEGIS_REDUCED_MOTION"] = "1" if enabled else "0"
        self.reduced_motion_changed.emit(enabled)

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Render safe configuration keys and runtime storage paths."""
        rows: list[tuple[str, str]] = [
            (key, str(value)) for key, value in self._settings.safe_summary().items()
        ]
        rows.extend(
            [
                ("resolved_database_path", snapshot.database_path),
                ("database_connected", str(snapshot.database_connected)),
                ("resolved_log_file", snapshot.log_file_path),
                ("python_runtime", snapshot.python_version),
                ("host_platform", snapshot.os_summary),
            ]
        )

        self._config_table.setRowCount(len(rows))
        for idx, (k, v) in enumerate(rows):
            self._config_table.setItem(idx, 0, QTableWidgetItem(k))
            self._config_table.setItem(idx, 1, QTableWidgetItem(v))
