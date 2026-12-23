"""Phase 5 Investigation Lab desktop workspace powered by LangGraph orchestration."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialogButtonBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.config.logging_config import get_logger
from app.incidents.schemas import IncidentFromInvestigationRequest
from app.orchestration.schemas import InvestigationRequest
from app.services.asset_service import AssetInventoryService
from app.services.correlation_service import CorrelationService
from app.services.incident_service import IncidentService
from app.services.ml_service import MLService
from app.services.orchestration_service import OrchestrationService
from app.services.risk_service import RiskScoringService
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.glass import (
    GlassButton,
    GlassDialog,
    GlassInput,
    GlassSearchBar,
    GlassTable,
    GlassToggle,
    apply_glass_tabs,
)
from app.ui.components.metric_card import GlassCard
from app.ui.components.relationship_graph import RelationshipGraphWidget
from app.ui.components.section_panel import GlassPanel
from app.ui.components.status_badge import GlassBadge
from app.ui.pages.base_page import BasePage
from app.workers.agent_workers import CorrelationWorker
from app.workers.ingestion_workers import WorkerCoordinator
from app.workers.orchestration_workers import OrchestrationWorker

logger = get_logger("ui.investigation_lab")


def _safe_json(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


class _EvidenceItemDialog(GlassDialog):
    """Read-only modal inspecting one traceable LangGraph evidence item."""

    def __init__(self, ev_obj: dict[str, Any], parent=None) -> None:
        ev_id = str(ev_obj.get("evidence_id", "evidence"))
        subtitle = (
            f"Agent: {ev_obj.get('originating_agent', '—')} · "
            f"Type: {ev_obj.get('source_type', '—')} · Ref: {ev_obj.get('source_id', '—')}"
        )
        super().__init__(
            f"Evidence Inspector — {ev_id}",
            subtitle=subtitle,
            icon_name="investigation",
            parent=parent,
        )
        self.setMinimumSize(560, 440)

        viewer = QPlainTextEdit()
        viewer.setReadOnly(True)
        epistemic_hint = str(ev_obj.get("epistemic_category") or "")
        if not epistemic_hint:
            st = str(ev_obj.get("source_type", ""))
            epistemic_hint = (
                "ML Predictions (Hypothesis)"
                if "ml" in st
                else "Threat Intelligence"
                if "threat_intel" in st
                else "Agent / Telemetry Evidence"
            )
        lines = [
            f"Evidence ID: {ev_id}",
            f"Originating Agent: {ev_obj.get('originating_agent', '—')}",
            f"Source Type: {ev_obj.get('source_type', '—')}",
            f"Original Source Reference: {ev_obj.get('source_id', '—')}",
            f"Timestamp: {ev_obj.get('timestamp', '—')}",
            f"Epistemic Category: {epistemic_hint}",
            f"Summary: {ev_obj.get('summary', '')}",
            "",
            "=== Supporting Details ===",
            json.dumps(ev_obj, indent=2, default=str),
        ]
        viewer.setPlainText("\n".join(lines))
        self.body_layout.addWidget(viewer, 1)

        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        btns.rejected.connect(self.reject)
        self.body_layout.addWidget(btns)


class InvestigationLabPage(BasePage):
    """Coordinated LangGraph investigation control plane and evidence explorer."""

    investigation_updated = Signal()
    incident_created = Signal()

    def __init__(
        self,
        orchestration_service: OrchestrationService,
        worker_coordinator: WorkerCoordinator,
        ml_service: MLService | None = None,
        incident_service: IncidentService | None = None,
        correlation_service: CorrelationService | None = None,
        asset_service: AssetInventoryService | None = None,
        risk_service: RiskScoringService | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._service = orchestration_service
        self._ml_service = ml_service
        self._incident_service = incident_service
        self._correlation_service = correlation_service
        self._asset_service = asset_service
        self._risk_service = risk_service
        self._workers = worker_coordinator
        self._active_worker: OrchestrationWorker | None = None
        self._corr_worker: CorrelationWorker | None = None
        self._selected_investigation_id: int | None = None
        self._metric_cards: dict[str, GlassCard] = {}
        self._current_findings: list[dict[str, Any]] = []
        self._current_evidence: list[dict[str, Any]] = []
        self._current_recommendations: list[dict[str, Any]] = []
        self._current_epistemic: dict[str, Any] = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        container = QWidget()
        container.setMinimumWidth(0)
        self._root_layout = QVBoxLayout(container)
        self._root_layout.setContentsMargins(14, 10, 14, 16)
        self._root_layout.setSpacing(12)
        scroll.setWidget(container)

        self._build_header_strip()
        self._build_metric_row()
        self._build_launcher_panel()
        self._build_tabs()

        self._refresh_context_banner()
        self._reload_history(load_latest=True)

    def _build_header_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("HeaderStrip")
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(12)

        layout.addWidget(GlassBadge("PHASE 6 · ML + LANGGRAPH", "live"))
        note = QLabel(
            "Integrated ML + LangGraph StateGraph coordinates SHA-256 validated ML flow inference "
            "and AEGIS's 6 defensive agents, correlates multi-source evidence cleanly, enforces "
            "step/timeout bounds, and separates ML predictions from verified facts."
        )
        note.setObjectName("MutedText")
        note.setWordWrap(True)
        layout.addWidget(note, 1)

        refresh_btn = GlassButton("Refresh Context", variant="secondary", icon_name="refresh")
        refresh_btn.clicked.connect(self._on_refresh_clicked)
        layout.addWidget(refresh_btn)

        self._root_layout.addWidget(strip)

    def _build_metric_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(10)
        defs = (
            ("total_inv", "Investigations", "0", "SQLite investigations table", False),
            ("latest_status", "Workflow Status", "IDLE", "Awaiting launch", False),
            ("steps_exec", "Graph Steps", "0 / 12", "Bounded supervisor loop", False),
            ("corr_findings", "Findings", "0", "Correlated & upstream", False),
            ("recs_count", "Recommendations", "0", "Human approval required", False),
        )
        for col, (key, label, value, detail, is_demo) in enumerate(defs):
            card = GlassCard(label, value, detail, state="standby", is_demo=is_demo)
            self._metric_cards[key] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)
        self._root_layout.addLayout(grid)

    def _build_launcher_panel(self) -> None:
        panel = GlassPanel(
            "Coordinated Investigation Launcher",
            badge_text="SUPERVISOR ROUTING",
            badge_variant="info",
        )
        form_row = QHBoxLayout()
        form_row.setSpacing(8)

        self._title_edit = GlassInput(
            "Investigation title...", text="Coordinated Threat Investigation"
        )

        self._mode_combo = QComboBox()
        self._mode_combo.addItem("Full Investigation", "full_investigation")
        self._mode_combo.addItem("Network Triage", "network_triage")
        self._mode_combo.addItem("ML Threat Audit", "ml_threat_audit")
        self._mode_combo.addItem("Log Security Audit", "log_audit")
        self._mode_combo.addItem("IOC Enrichment", "ioc_enrichment")
        self._mode_combo.addItem("Custom Investigation", "custom")
        self._mode_combo.currentIndexChanged.connect(self._on_mode_changed)

        self._focus_edit = GlassInput("Optional target IPs / focus indicator (comma-separated)...")

        self._max_steps_spin = QSpinBox()
        self._max_steps_spin.setRange(3, 25)
        self._max_steps_spin.setValue(12)
        self._max_steps_spin.setPrefix("Max Steps: ")

        self._timeout_spin = QSpinBox()
        self._timeout_spin.setRange(5, 600)
        self._timeout_spin.setValue(60)
        self._timeout_spin.setSuffix("s Timeout")

        form_row.addWidget(self._title_edit, 2)
        form_row.addWidget(self._mode_combo, 1)
        form_row.addWidget(self._focus_edit, 2)
        panel.body_layout.addLayout(form_row)

        ml_row = QHBoxLayout()
        ml_row.setSpacing(8)
        self._model_combo = QComboBox()
        self._model_combo.setMinimumWidth(180)
        self._model_combo.addItem("Auto (Active Validated ML Model)", None)
        self._model_status_badge = GlassBadge("ML READY", "info")

        self._force_ml_cb = GlassToggle("Re-run ML Inference")
        self._second_pass_cb = GlassToggle("Adaptive 2nd-Pass IOC Check", checked=True)
        self._use_llm_cb = GlassToggle("Optional Ollama Synthesis")

        ml_row.addWidget(QLabel("ML Model:"))
        ml_row.addWidget(self._model_combo, 1)
        ml_row.addWidget(self._model_status_badge)
        ml_row.addWidget(self._max_steps_spin)
        ml_row.addWidget(self._timeout_spin)
        panel.body_layout.addLayout(ml_row)

        toggle_row = QHBoxLayout()
        toggle_row.setSpacing(12)
        toggle_row.addWidget(self._force_ml_cb)
        toggle_row.addWidget(self._second_pass_cb)
        toggle_row.addWidget(self._use_llm_cb)
        toggle_row.addStretch(1)
        panel.body_layout.addLayout(toggle_row)

        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(10)
        self._context_badge = GlassBadge("CONTEXT", "info")
        self._context_lbl = QLabel("")
        self._context_lbl.setObjectName("MutedText")
        self._context_lbl.setWordWrap(True)

        self._cancel_btn = GlassButton("Cancel", variant="danger", icon_name="cancel")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)

        self._launch_btn = GlassButton(
            "Launch Investigation", variant="primary", icon_name="investigation"
        )
        self._launch_btn.clicked.connect(self._on_launch_clicked)

        ctrl_row.addWidget(self._context_badge)
        ctrl_row.addWidget(self._context_lbl, 1)
        ctrl_row.addWidget(self._cancel_btn)
        ctrl_row.addWidget(self._launch_btn)
        panel.body_layout.addLayout(ctrl_row)

        prog_row = QHBoxLayout()
        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_lbl = QLabel("Ready — configure parameters and launch investigation.")
        self._progress_lbl.setObjectName("MutedText")
        self._live_counts_lbl = QLabel("Steps: 0 completed · 0 skipped · 0 failed")
        self._live_counts_lbl.setObjectName("MonoText")
        prog_row.addWidget(self._progress_bar, 1)
        prog_row.addWidget(self._progress_lbl, 2)
        prog_row.addWidget(self._live_counts_lbl)
        panel.body_layout.addLayout(prog_row)

        self._custom_agents_frame = QFrame()
        custom_lay = QHBoxLayout(self._custom_agents_frame)
        custom_lay.setContentsMargins(0, 4, 0, 0)
        custom_lay.setSpacing(10)
        custom_lay.addWidget(QLabel("Custom Preset Nodes:"))
        self._custom_agent_checks: dict[str, QCheckBox] = {}
        for agent_key, label in (
            ("ml_inference", "ML Scoring"),
            ("network_monitoring", "Network"),
            ("threat_detection", "Detection"),
            ("log_analysis", "Logs"),
            ("threat_intelligence", "Threat Intel"),
            ("investigation", "Correlate"),
            ("incident_response", "Response"),
        ):
            cb = QCheckBox(label)
            cb.setChecked(True)
            self._custom_agent_checks[agent_key] = cb
            custom_lay.addWidget(cb)
        custom_lay.addStretch(1)
        self._custom_agents_frame.setVisible(False)
        panel.body_layout.addWidget(self._custom_agents_frame)

        self._root_layout.addWidget(panel)

    def _build_tabs(self) -> None:
        self._tabs = QTabWidget()
        apply_glass_tabs(self._tabs)
        self._tabs.addTab(self._build_workspace_tab(), "Orchestration · Evidence")
        self._tabs.addTab(self._build_correlation_tab(), "Correlated Timeline · Graph")
        self._tabs.addTab(self._build_history_tab(), "Investigation History")
        self._tabs.addTab(self._build_compare_tab(), "Compare Investigations")
        self._root_layout.addWidget(self._tabs, 1)

    def _build_workspace_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        splitter = QSplitter(Qt.Orientation.Vertical)
        layout.addWidget(splitter, 1)

        # Top: Execution Timeline & Supervisor Routing Decisions
        tl_panel = GlassPanel(
            "Agent Execution Timeline & Supervisor Decisions",
            badge_text="STATEGRAPH TRACE",
            badge_variant="live",
        )
        self._timeline_table = GlassTable(
            0,
            7,
            headers=[
                "Step",
                "Node",
                "Status",
                "Findings",
                "Evidence",
                "Duration",
                "Routing / Outcome",
            ],
        )
        self._timeline_table.setMinimumHeight(140)
        t_hdr = self._timeline_table.horizontalHeader()
        for col in (0, 1, 2, 3, 4, 5):
            t_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        t_hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        tl_panel.body_layout.addWidget(self._timeline_table, 1)
        splitter.addWidget(tl_panel)

        # Middle compact incident conversion / linking bar
        inc_bar = QFrame()
        inc_bar.setObjectName("HeaderStrip")
        inc_lay = QHBoxLayout(inc_bar)
        inc_lay.setContentsMargins(10, 6, 10, 6)
        inc_lay.setSpacing(8)
        inc_lay.addWidget(GlassBadge("PHASE 7 · INCIDENT HANDOFF", "info"))

        self._inc_sev_combo = QComboBox()
        self._inc_sev_combo.addItem("Severity: Auto", None)
        for sev in ("Critical", "High", "Medium", "Low", "Informational"):
            self._inc_sev_combo.addItem(f"Severity: {sev}", sev)

        self._create_incident_btn = GlassButton(
            "Create Suspected Incident", variant="primary", icon_name="reports"
        )
        self._create_incident_btn.clicked.connect(self._on_create_incident_clicked)

        self._existing_incident_combo = QComboBox()
        self._link_incident_btn = GlassButton("Link to Incident", variant="secondary")
        self._link_incident_btn.clicked.connect(self._on_link_to_incident_clicked)

        self._incident_handoff_lbl = QLabel(
            "Select a completed investigation to open or link an incident."
        )
        self._incident_handoff_lbl.setObjectName("MutedText")
        self._incident_handoff_lbl.setWordWrap(True)

        inc_lay.addWidget(self._inc_sev_combo)
        inc_lay.addWidget(self._create_incident_btn)
        inc_lay.addWidget(self._existing_incident_combo, 1)
        inc_lay.addWidget(self._link_incident_btn)
        inc_lay.addWidget(self._incident_handoff_lbl, 1)
        layout.insertWidget(0, inc_bar)

        # Bottom: Findings, ML Explanations, Epistemic Separation, Provenance, Recommendations
        self._detail_tabs = QTabWidget()
        apply_glass_tabs(self._detail_tabs)
        self._detail_tabs.addTab(self._build_summary_subtab(), "Consolidated Summary · Gaps")
        self._detail_tabs.addTab(self._build_ml_subtab(), "ML Evidence · Explanations")
        self._detail_tabs.addTab(self._build_epistemic_subtab(), "Fact vs Prediction Separation")
        self._detail_tabs.addTab(self._build_findings_subtab(), "Correlated Findings")
        self._detail_tabs.addTab(self._build_evidence_subtab(), "Traceable Evidence")
        self._detail_tabs.addTab(self._build_recommendations_subtab(), "Defensive Recommendations")
        splitter.addWidget(self._detail_tabs)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        return tab

    def _build_summary_subtab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(8)

        self._empty_notice = EmptyStateWidget(
            "No Coordinated Investigation Selected",
            (
                "Launch a LangGraph investigation above or select a case in Investigation History "
                "to inspect supervisor decisions, correlations, and recommendations."
            ),
            badge_text="READY",
            badge_variant="info",
        )
        layout.addWidget(self._empty_notice)

        self._summary_view = QPlainTextEdit()
        self._summary_view.setReadOnly(True)
        self._summary_view.setMinimumHeight(110)

        self._gaps_view = QPlainTextEdit()
        self._gaps_view.setReadOnly(True)
        self._gaps_view.setMaximumHeight(110)

        layout.addWidget(self._summary_view, 1)
        layout.addWidget(QLabel("Missing Evidence, Skipped Stages & Warnings:"))
        layout.addWidget(self._gaps_view)
        return page

    def _build_ml_subtab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(6)

        self._ml_summary_view = QPlainTextEdit()
        self._ml_summary_view.setReadOnly(True)
        self._ml_summary_view.setMaximumHeight(130)

        self._entities_table = GlassTable(
            0, 4, headers=["Entity", "Corroborated", "Sources / Agents", "Evidence References"]
        )
        hdr = self._entities_table.horizontalHeader()
        for col in (0, 1, 2):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)

        layout.addWidget(QLabel("Validated ML Inference, Feature Drivers & Uncertainty Caveats:"))
        layout.addWidget(self._ml_summary_view)
        layout.addWidget(QLabel("Cross-Flow & Cross-Agent Correlated Entities:"))
        layout.addWidget(self._entities_table, 1)
        return page

    def _build_epistemic_subtab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(6)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("Evidence Epistemic Bucket:"))
        self._epistemic_combo = QComboBox()
        self._epistemic_combo.addItem("All Buckets Overview", "all")
        self._epistemic_combo.addItem("1. Verified Local Facts", "verified_facts")
        self._epistemic_combo.addItem("2. ML Predictions (Unverified)", "ml_predictions")
        self._epistemic_combo.addItem("3. Agent Interpretations", "agent_interpretations")
        self._epistemic_combo.addItem(
            "4. Threat Intelligence Matches", "threat_intelligence_matches"
        )
        self._epistemic_combo.addItem("5. Advisory Recommendations", "analyst_recommendations")
        self._epistemic_combo.currentIndexChanged.connect(self._render_epistemic)
        top_row.addWidget(self._epistemic_combo, 1)
        layout.addLayout(top_row)

        self._epistemic_view = QPlainTextEdit()
        self._epistemic_view.setReadOnly(True)
        layout.addWidget(self._epistemic_view, 1)
        return page

    def _build_findings_subtab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(6)

        self._finding_filter = GlassSearchBar("Filter findings by agent, severity, or title...")
        self._finding_filter.textChanged.connect(self._render_findings)
        layout.addWidget(self._finding_filter)

        self._findings_table = GlassTable(
            0,
            6,
            headers=[
                "Origin Agent",
                "Severity",
                "Confidence",
                "Category",
                "Title",
                "Evidence Refs",
            ],
        )
        hdr = self._findings_table.horizontalHeader()
        for col in (0, 1, 2, 3, 5):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._findings_table.itemSelectionChanged.connect(self._on_finding_selected)

        self._finding_detail = QPlainTextEdit()
        self._finding_detail.setReadOnly(True)
        self._finding_detail.setMaximumHeight(105)

        layout.addWidget(self._findings_table, 2)
        layout.addWidget(self._finding_detail, 1)
        return page

    def _build_evidence_subtab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(6)

        ev_bar = QHBoxLayout()
        self._evidence_filter = GlassSearchBar("Filter evidence by originating agent or ID...")
        self._evidence_filter.textChanged.connect(self._render_evidence)
        ev_bar.addWidget(self._evidence_filter, 1)
        self._inspect_ev_btn = GlassButton("Inspect Evidence Item", variant="secondary")
        self._inspect_ev_btn.clicked.connect(self._open_evidence_modal)
        ev_bar.addWidget(self._inspect_ev_btn)
        layout.addLayout(ev_bar)

        self._evidence_table = GlassTable(
            0,
            6,
            headers=["Origin Agent", "Step", "Evidence ID", "Source Type", "Source ID", "Summary"],
        )
        hdr = self._evidence_table.horizontalHeader()
        for col in (0, 1, 2, 3, 4):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self._evidence_table.itemSelectionChanged.connect(self._on_evidence_selected)
        self._evidence_table.itemDoubleClicked.connect(lambda _item: self._open_evidence_modal())

        self._evidence_detail = QPlainTextEdit()
        self._evidence_detail.setReadOnly(True)
        self._evidence_detail.setMaximumHeight(105)

        layout.addWidget(self._evidence_table, 2)
        layout.addWidget(self._evidence_detail, 1)
        return page

    def _build_recommendations_subtab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(6)

        self._recs_table = GlassTable(
            0,
            5,
            headers=[
                "Severity",
                "Recommendation",
                "Policy",
                "Evidence Refs",
                "Reasoning & Next Steps",
            ],
        )
        hdr = self._recs_table.horizontalHeader()
        for col in (0, 2, 3):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._recs_table.itemSelectionChanged.connect(self._on_rec_selected)

        self._rec_detail = QPlainTextEdit()
        self._rec_detail.setReadOnly(True)
        self._rec_detail.setMaximumHeight(105)

        layout.addWidget(self._recs_table, 2)
        layout.addWidget(self._rec_detail, 1)
        return page

    def _build_history_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(8)

        filter_row = QHBoxLayout()
        self._hist_search = GlassSearchBar("Search investigation UID, title, focus indicator...")
        self._hist_search.textChanged.connect(lambda: self._reload_history(load_latest=False))
        filter_row.addWidget(self._hist_search, 2)

        self._hist_status_combo = QComboBox()
        for label, val in (
            ("All Statuses", "ALL"),
            ("Completed", "completed"),
            ("Running", "running"),
            ("Cancelled", "cancelled"),
            ("Failed", "failed"),
        ):
            self._hist_status_combo.addItem(label, val)
        self._hist_status_combo.currentIndexChanged.connect(
            lambda: self._reload_history(load_latest=False)
        )
        filter_row.addWidget(self._hist_status_combo)

        clear_hist = GlassButton("Clear Filters", variant="secondary")
        clear_hist.clicked.connect(self._clear_history_filters)
        filter_row.addWidget(clear_hist)
        layout.addLayout(filter_row)

        self._history_table = GlassTable(
            0,
            8,
            headers=["ID", "UID", "Started UTC", "Title", "Mode", "Status", "Steps", "Duration"],
        )
        self._history_table.setSortingEnabled(True)
        hdr = self._history_table.horizontalHeader()
        for col in (0, 1, 2, 4, 5, 6, 7):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._history_table.itemSelectionChanged.connect(self._on_history_selected)
        layout.addWidget(self._history_table, 1)

        self._history_preview = QPlainTextEdit()
        self._history_preview.setReadOnly(True)
        self._history_preview.setMaximumHeight(120)
        layout.addWidget(self._history_preview)
        return tab

    def _build_compare_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        ctrl = QHBoxLayout()
        ctrl.addWidget(QLabel("Investigation A:"))
        self._cmp_a_combo = QComboBox()
        ctrl.addWidget(self._cmp_a_combo, 1)
        ctrl.addWidget(QLabel("Investigation B:"))
        self._cmp_b_combo = QComboBox()
        ctrl.addWidget(self._cmp_b_combo, 1)
        cmp_btn = GlassButton("Compare Results", variant="primary", icon_name="investigation")
        cmp_btn.clicked.connect(self._compare_investigations)
        ctrl.addWidget(cmp_btn)
        layout.addLayout(ctrl)

        self._cmp_table = GlassTable(
            0, 3, headers=["Metric / Field", "Investigation A", "Investigation B"]
        )
        self._cmp_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self._cmp_table, 2)

        self._cmp_summary = QPlainTextEdit()
        self._cmp_summary.setReadOnly(True)
        self._cmp_summary.setMaximumHeight(140)
        self._cmp_summary.setPlainText(
            "Select two completed/stored investigations above and click 'Compare Results'."
        )
        layout.addWidget(self._cmp_summary, 1)
        return tab

    # ------------------------------------------------------------------
    # Actions & Worker Lifecycle
    # ------------------------------------------------------------------

    def prefill_investigation(
        self,
        *,
        title: str | None = None,
        request_type: str | None = None,
        focus_indicator: str | None = None,
        model_id: int | None = None,
    ) -> None:
        """Populate launcher inputs from external triage pages (Threat Detection / Intel)."""
        if title:
            self._title_edit.setText(title)
        if request_type:
            idx = self._mode_combo.findData(request_type)
            if idx >= 0:
                self._mode_combo.setCurrentIndex(idx)
        if focus_indicator is not None:
            self._focus_edit.setText(focus_indicator)
        if model_id is not None:
            self._reload_models()
            m_idx = self._model_combo.findData(int(model_id))
            if m_idx >= 0:
                self._model_combo.setCurrentIndex(m_idx)

    def _on_mode_changed(self) -> None:
        is_custom = self._mode_combo.currentData() == "custom"
        self._custom_agents_frame.setVisible(is_custom)

    def _clear_history_filters(self) -> None:
        self._hist_search.clear()
        self._hist_status_combo.setCurrentIndex(0)
        self._reload_history(load_latest=False)

    def _on_refresh_clicked(self) -> None:
        self._refresh_context_banner()
        self._reload_history(load_latest=False)

    def _refresh_context_banner(self) -> None:
        ctx = self._service.inspect_context_readiness()
        self._context_lbl.setText(
            f"Flows: {ctx['flows_count']:,} | Validated ML: {ctx['validated_models_count']} | "
            f"Logs: {'Yes' if ctx['log_exists'] else 'DB Events'} | "
            f"Local IOCs: {ctx['local_ti_feed_count']}"
        )
        self._reload_models()

    def _reload_models(self) -> None:
        prev_selection = self._model_combo.currentData()
        self._model_combo.blockSignals(True)
        self._model_combo.clear()
        self._model_combo.addItem("Auto (Active Validated ML Model)", None)
        models = self._ml_service.list_models(limit=50) if self._ml_service is not None else []
        validated_cnt = 0
        for m in models:
            if m.validation_status == "validated":
                validated_cnt += 1
            active_tag = " · ACTIVE" if m.is_active else ""
            label = (
                f"#{m.id} · {m.model_name} {m.model_version} "
                f"({m.model_type} · {m.validation_status.upper()}{active_tag})"
            )
            self._model_combo.addItem(label, m.id)
        if prev_selection is not None:
            idx = self._model_combo.findData(prev_selection)
            if idx >= 0:
                self._model_combo.setCurrentIndex(idx)
        self._model_combo.blockSignals(False)
        if validated_cnt > 0:
            self._model_status_badge.set_state(f"{validated_cnt} VALIDATED", "live")
        elif models:
            self._model_status_badge.set_state("UNVALIDATED", "error")
        else:
            self._model_status_badge.set_state("NO MODELS", "standby")

    def _on_launch_clicked(self) -> None:
        if self._active_worker is not None:
            return
        title = self._title_edit.text().strip()
        if not title:
            self._context_badge.set_state("INVALID INPUT", "error")
            self._progress_lbl.setText("Investigation title cannot be empty.")
            return

        raw_focus = self._focus_edit.text().strip()
        indicators = [part.strip() for part in raw_focus.split(",") if part.strip()]
        mode = self._mode_combo.currentData()
        selected_agents = None
        if mode == "custom":
            chosen = [k for k, cb in self._custom_agent_checks.items() if cb.isChecked()]
            if not chosen:
                self._context_badge.set_state("INVALID INPUT", "error")
                self._progress_lbl.setText("Select at least one node for Custom Investigation.")
                return
            selected_agents = chosen
        try:
            request = InvestigationRequest(
                title=title,
                request_type=mode,
                focus_indicator=indicators[0] if indicators else "",
                indicators=indicators,
                model_id=self._model_combo.currentData(),
                selected_agents=selected_agents,
                force_ml_re_evaluate=self._force_ml_cb.isChecked(),
                max_steps=self._max_steps_spin.value(),
                timeout_sec=self._timeout_spin.value(),
                allow_second_pass=self._second_pass_cb.isChecked(),
                use_llm=self._use_llm_cb.isChecked(),
            )
        except Exception as exc:
            self._context_badge.set_state("INVALID INPUT", "error")
            self._progress_lbl.setText(f"Invalid request input: {exc}")
            return
        worker = OrchestrationWorker(self._service, request)
        self._active_worker = worker
        self._set_running_state(True, f"Starting LangGraph investigation '{title}'...")

        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_worker_completed)
        worker.cancelled.connect(self._on_worker_cancelled)
        worker.failed.connect(self._on_worker_failed)
        worker.finished.connect(self._on_worker_finished)
        self._workers.start_worker(worker)

    def _on_cancel_clicked(self) -> None:
        if self._active_worker is not None:
            self._progress_lbl.setText("Cancelling LangGraph investigation...")
            self._active_worker.request_cancel()

    def _set_running_state(self, running: bool, message: str) -> None:
        self._launch_btn.setEnabled(not running)
        self._cancel_btn.setEnabled(running)
        self._progress_lbl.setText(message)
        if running:
            self._progress_bar.setValue(5)
            self._metric_cards["latest_status"].update_data(
                "RUNNING", "LangGraph supervisor active", state="standby", is_demo=False
            )

    def _on_worker_progress(self, pct: int, msg: str) -> None:
        self._progress_bar.setValue(pct)
        self._progress_lbl.setText(msg)

    def _on_worker_completed(self, payload: dict) -> None:
        self._progress_bar.setValue(100)
        res = payload.get("result", {})
        uid = payload.get("investigation_uid", "")
        dur = res.get("duration_sec", 0.0)
        self._progress_lbl.setText(f"Completed {uid} in {dur:.2f}s")
        self._context_badge.set_state("COMPLETED", "live")
        self._reload_history(focus_id=payload.get("investigation_id"))
        self._refresh_context_banner()
        self.investigation_updated.emit()

    def _on_worker_cancelled(self, reason: str) -> None:
        self._progress_bar.setValue(0)
        self._progress_lbl.setText(f"Cancelled: {reason}")
        self._context_badge.set_state("CANCELLED", "standby")
        self._reload_history(load_latest=True)
        self.investigation_updated.emit()

    def _on_worker_failed(self, error_msg: str) -> None:
        self._progress_bar.setValue(0)
        self._progress_lbl.setText(f"Failed: {error_msg}")
        self._context_badge.set_state("FAILED", "error")
        self._reload_history(load_latest=True)
        self.investigation_updated.emit()

    def _on_worker_finished(self) -> None:
        self._active_worker = None
        self._launch_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)

    # ------------------------------------------------------------------
    # Rendering & Persistence Inspection
    # ------------------------------------------------------------------

    def _reload_history(self, *, focus_id: int | None = None, load_latest: bool = False) -> None:
        all_records = self._service.list_investigations(limit=50)
        completed_count = sum(1 for r in all_records if r.status == "completed")
        self._metric_cards["total_inv"].update_data(
            str(len(all_records)),
            f"{completed_count} completed",
            state="active" if all_records else "standby",
            is_demo=False,
        )

        # Keep comparison selectors updated with all persisted records
        prev_a = self._cmp_a_combo.currentData()
        prev_b = self._cmp_b_combo.currentData()
        self._cmp_a_combo.clear()
        self._cmp_b_combo.clear()
        for r in all_records:
            lbl = f"#{r.id} [{r.investigation_uid}] {r.title[:44]} ({r.status})"
            self._cmp_a_combo.addItem(lbl, r.id)
            self._cmp_b_combo.addItem(lbl, r.id)
        if prev_a is not None:
            ia = self._cmp_a_combo.findData(prev_a)
            if ia >= 0:
                self._cmp_a_combo.setCurrentIndex(ia)
        if prev_b is not None:
            ib = self._cmp_b_combo.findData(prev_b)
            if ib >= 0:
                self._cmp_b_combo.setCurrentIndex(ib)
        elif len(all_records) >= 2:
            self._cmp_b_combo.setCurrentIndex(1)

        term = self._hist_search.text().strip().lower() if hasattr(self, "_hist_search") else ""
        st_f = (
            str(self._hist_status_combo.currentData() or "ALL")
            if hasattr(self, "_hist_status_combo")
            else "ALL"
        )
        records = [
            r
            for r in all_records
            if (st_f == "ALL" or r.status == st_f)
            and (
                not term
                or term in r.investigation_uid.lower()
                or term in r.title.lower()
                or term in (r.focus_indicator or "").lower()
            )
        ]

        self._history_table.setSortingEnabled(False)
        self._history_table.setRowCount(len(records))
        for idx, rec in enumerate(records):
            ts = rec.started_at.strftime("%Y-%m-%d %H:%M:%S") if rec.started_at else "—"
            dur = f"{rec.duration_sec:.2f}s" if rec.duration_sec is not None else "—"
            vals = (
                str(rec.id),
                rec.investigation_uid,
                ts,
                rec.title,
                rec.request_type,
                rec.status.upper(),
                f"{rec.steps_executed}/{rec.max_steps}",
                dur,
            )
            for col, val in enumerate(vals):
                item = QTableWidgetItem(val)
                item.setData(Qt.ItemDataRole.UserRole, rec.id)
                self._history_table.setItem(idx, col, item)
        self._history_table.setSortingEnabled(True)

        target = None
        if focus_id is not None:
            target = self._service.get_investigation(focus_id)
        elif load_latest and all_records:
            target = all_records[0]

        if target is not None:
            self._display_investigation(target)
        elif not all_records:
            self._clear_views()

    def _on_history_selected(self) -> None:
        rows = self._history_table.selectionModel().selectedRows()
        if not rows:
            return
        cell = self._history_table.item(rows[0].row(), 0)
        if cell is None:
            return
        inv_id = cell.data(Qt.ItemDataRole.UserRole)
        rec = self._service.get_investigation(int(inv_id)) if inv_id is not None else None
        if rec is None:
            return
        self._history_preview.setPlainText(
            f"Investigation {rec.investigation_uid} (#{rec.id}) · {rec.status.upper()}\n"
            f"Summary: {rec.consolidated_summary}\n"
            + (f"Error: {rec.error_message}\n" if rec.error_message else "")
        )
        self._display_investigation(rec)

    def _clear_views(self) -> None:
        self._empty_notice.setVisible(True)
        self._timeline_table.setRowCount(0)
        self._summary_view.clear()
        self._gaps_view.clear()
        self._ml_summary_view.setPlainText("No ML inference executed or selected yet.")
        self._entities_table.setRowCount(0)
        if hasattr(self, "_rel_graph"):
            self._rel_graph.clear_graph()
        self._current_epistemic = {}
        self._epistemic_view.setPlainText("No investigation epistemic breakdown yet.")
        self._current_findings = []
        self._current_evidence = []
        self._current_recommendations = []
        self._findings_table.setRowCount(0)
        self._finding_detail.setPlainText("No investigation findings yet.")
        self._evidence_table.setRowCount(0)
        self._evidence_detail.setPlainText("No investigation evidence yet.")
        self._recs_table.setRowCount(0)
        self._rec_detail.setPlainText("No recommendations generated yet.")

    def _display_investigation(self, rec: Any) -> None:
        self._selected_investigation_id = rec.id
        self._empty_notice.setVisible(False)
        self._refresh_incident_handoff_controls()
        sequence = _safe_json(rec.execution_sequence_json, [])
        decisions = _safe_json(rec.supervisor_decisions_json, [])
        self._current_findings = _safe_json(rec.correlated_findings_json, [])
        self._current_evidence = _safe_json(rec.evidence_refs_json, [])
        self._current_recommendations = _safe_json(rec.recommendations_json, [])
        self._current_epistemic = _safe_json(getattr(rec, "epistemic_sections_json", "{}"), {})
        pred_summary = _safe_json(getattr(rec, "prediction_summary_json", "{}"), {})
        corr_entities = _safe_json(getattr(rec, "correlated_entities_json", "[]"), [])
        conf_assess = _safe_json(getattr(rec, "confidence_assessment_json", "{}"), {})
        missing = _safe_json(rec.missing_evidence_json, [])
        warnings = _safe_json(rec.warnings_json, [])

        # Combine sequence steps + finalize decision for timeline visibility
        self._timeline_table.setRowCount(len(sequence))
        for idx, step_obj in enumerate(sequence):
            rationale = next(
                (
                    d.get("rationale", "")
                    for d in decisions
                    if d.get("chosen_node") == step_obj.get("node")
                ),
                step_obj.get("summary", ""),
            )
            vals = (
                str(step_obj.get("step", idx + 1)),
                str(step_obj.get("node", "")),
                str(step_obj.get("status", "")).upper(),
                str(step_obj.get("findings_count", 0)),
                str(step_obj.get("evidence_count", 0)),
                f"{float(step_obj.get('duration_sec', 0.0)):.2f}s",
                str(step_obj.get("error_message") or rationale),
            )
            for col, val in enumerate(vals):
                self._timeline_table.setItem(idx, col, QTableWidgetItem(val))

        comp_steps = sum(1 for s in sequence if str(s.get("status", "")).lower() == "completed")
        skip_steps = sum(1 for d in decisions if "skip" in str(d.get("rationale", "")).lower())
        fail_steps = sum(
            1 for s in sequence if str(s.get("status", "")).lower() in ("failed", "error")
        )
        self._live_counts_lbl.setText(
            f"Steps: {comp_steps} completed · {skip_steps} skipped notes · {fail_steps} failed"
        )

        eval_cnt = int(getattr(rec, "evaluated_flow_count", 0) or 0)
        susp_cnt = int(getattr(rec, "suspicious_flow_count", 0) or 0)
        model_label = (
            f"{rec.model_name} {rec.model_version or ''}".strip()
            if getattr(rec, "model_name", None)
            else "None applied"
        )
        summary_lines = [
            f"UID: {rec.investigation_uid} | Title: {rec.title} | Mode: {rec.request_type}",
            f"Status: {rec.status.upper()} | Steps: {rec.steps_executed}/{rec.max_steps} | "
            f"ML Model: {model_label} | Flows Evaluated: {eval_cnt} (Suspicious: {susp_cnt}) | "
            f"LLM Used: {'Yes (' + str(rec.llm_model) + ')' if rec.llm_used else 'Deterministic'}",
            "",
            rec.consolidated_summary or "",
        ]
        if rec.error_message:
            summary_lines.extend(["", f"Error: {rec.error_message}"])
        self._summary_view.setPlainText("\n".join(summary_lines))

        gap_lines = [f"[MISSING] {m}" for m in missing] + [f"[WARNING] {w}" for w in warnings]
        self._gaps_view.setPlainText(
            "\n".join(gap_lines) if gap_lines else "No missing evidence gaps or warnings reported."
        )

        self._render_ml_section(rec, pred_summary, corr_entities, conf_assess)
        self._render_epistemic()
        self._render_findings()
        self._render_evidence()
        self._render_recommendations()
        self._update_relationship_graph(rec, corr_entities)

        st_upper = rec.status.upper()
        st_color = (
            "active"
            if rec.status == "completed"
            else "error"
            if rec.status in {"failed", "timed_out"}
            else "standby"
        )
        self._metric_cards["latest_status"].update_data(
            st_upper,
            f"{rec.investigation_uid} · {eval_cnt} flows ({susp_cnt} susp.)",
            state=st_color,
            is_demo=False,
        )
        self._metric_cards["steps_exec"].update_data(
            f"{rec.steps_executed} / {rec.max_steps}",
            f"{len(decisions)} supervisor decisions",
            state="active" if sequence else "standby",
            is_demo=False,
        )
        self._metric_cards["corr_findings"].update_data(
            str(len(self._current_findings)),
            f"{len(self._current_evidence)} evidence artifacts",
            state="active" if self._current_findings else "standby",
            is_demo=False,
        )
        self._metric_cards["recs_count"].update_data(
            str(len(self._current_recommendations)),
            "Human approval required",
            state="active" if self._current_recommendations else "standby",
            is_demo=False,
        )

    def _render_ml_section(
        self,
        rec: Any,
        pred_summary: dict[str, Any],
        corr_entities: list[dict[str, Any]],
        conf_assess: dict[str, Any],
    ) -> None:
        if not pred_summary and not getattr(rec, "model_name", None):
            self._ml_summary_view.setPlainText(
                "No ML model was executed for this investigation "
                "(missing flows/model or preset skipped ML)."
            )
        else:
            imp_items = pred_summary.get("top_feature_importances") or []
            imp_str = ", ".join(
                f"{item.get('feature')} ({float(item.get('importance', 0.0)):.3f})"
                for item in imp_items[:5]
                if isinstance(item, dict)
            )
            unc_notes = conf_assess.get("uncertainty_notes") or []
            lines = [
                f"Model: {getattr(rec, 'model_name', '—')} {getattr(rec, 'model_version', '')} "
                f"(type={pred_summary.get('model_type', '—')}, "
                f"algorithm={pred_summary.get('algorithm', '—')}, "
                f"experiment=#{pred_summary.get('experiment_id', '—')})",
                f"Flows Evaluated: {getattr(rec, 'evaluated_flow_count', 0)} "
                f"(new={pred_summary.get('newly_evaluated_count', '—')}, "
                f"reused={pred_summary.get('reused_count', '—')}) | "
                f"Suspicious: {getattr(rec, 'suspicious_flow_count', 0)} | "
                f"Score Type: {pred_summary.get('score_type', '—')} | "
                f"Threshold: {pred_summary.get('decision_threshold', '—')}",
                f"Class Counts: {json.dumps(pred_summary.get('class_counts', {}))}",
            ]
            if imp_str:
                lines.append(f"Top Feature Drivers: {imp_str}")
            if unc_notes:
                lines.append(
                    "Uncertainty / Domain Caveats: " + " | ".join(str(u) for u in unc_notes)
                )
            self._ml_summary_view.setPlainText("\n".join(lines))

        self._entities_table.setRowCount(len(corr_entities))
        for idx, ent in enumerate(corr_entities):
            vals = (
                str(ent.get("entity", "")),
                "YES" if ent.get("corroborated") else "NO",
                ", ".join(str(s) for s in ent.get("sources", [])),
                ", ".join(str(r) for r in ent.get("evidence_refs", [])),
            )
            for col, val in enumerate(vals):
                self._entities_table.setItem(idx, col, QTableWidgetItem(val))

    def _render_epistemic(self) -> None:
        if not self._current_epistemic:
            self._epistemic_view.setPlainText("No epistemic separation metadata recorded.")
            return
        bucket = self._epistemic_combo.currentData()
        labels = [
            ("verified_facts", "1. VERIFIED LOCAL FACTS"),
            ("ml_predictions", "2. ML PREDICTIONS (STATISTICAL — NOT VERIFIED INCIDENTS)"),
            ("agent_interpretations", "3. AGENT INTERPRETATIONS"),
            ("threat_intelligence_matches", "4. THREAT INTELLIGENCE MATCHES"),
            ("analyst_recommendations", "5. ADVISORY RECOMMENDATIONS (HUMAN APPROVAL REQUIRED)"),
        ]
        blocks: list[str] = []
        for key, heading in labels:
            if bucket != "all" and bucket != key:
                continue
            items = self._current_epistemic.get(key) or []
            blocks.append(f"=== {heading} ({len(items)}) ===")
            if not items:
                blocks.append("  (none recorded)")
            else:
                for item in items[:25]:
                    if isinstance(item, dict):
                        title_or_sum = item.get("title") or item.get("summary") or str(item)
                        extra = item.get("source") or item.get("originating_agent") or ""
                        suffix = f" [{extra}]" if extra else ""
                        blocks.append(f"  - {title_or_sum}{suffix}")
                    else:
                        blocks.append(f"  - {item}")
            blocks.append("")
        self._epistemic_view.setPlainText("\n".join(blocks).strip())

    def _render_findings(self) -> None:
        needle = self._finding_filter.text().strip().lower()
        rows = [
            f
            for f in self._current_findings
            if not needle
            or needle in str(f.get("originating_agent", "")).lower()
            or needle in str(f.get("title", "")).lower()
            or needle in str(f.get("severity", "")).lower()
        ]
        self._findings_table.setRowCount(len(rows))
        for idx, f_obj in enumerate(rows):
            vals = (
                str(f_obj.get("originating_agent", "—")),
                str(f_obj.get("severity", "info")).upper(),
                f"{float(f_obj.get('confidence', 0.0)):.2f}",
                str(f_obj.get("category", "")),
                str(f_obj.get("title", "")),
                ", ".join(str(r) for r in f_obj.get("evidence_refs", [])),
            )
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, f_obj)
                self._findings_table.setItem(idx, col, cell)
        if rows:
            self._findings_table.selectRow(0)
        else:
            self._finding_detail.setPlainText("0 findings matched.")

    def _on_finding_selected(self) -> None:
        sel = self._findings_table.selectionModel().selectedRows()
        if not sel:
            return
        cell = self._findings_table.item(sel[0].row(), 0)
        obj = cell.data(Qt.ItemDataRole.UserRole) if cell else {}
        if isinstance(obj, dict):
            self._finding_detail.setPlainText(
                f"Originating Agent: {obj.get('agent_name', obj.get('originating_agent', '—'))}\n"
                f"Description: {obj.get('description', '')}\n"
                f"Reasoning: {obj.get('reasoning', '')}"
            )

    def _render_evidence(self) -> None:
        needle = self._evidence_filter.text().strip().lower()
        rows = [
            ev
            for ev in self._current_evidence
            if not needle
            or needle in str(ev.get("originating_agent", "")).lower()
            or needle in str(ev.get("evidence_id", "")).lower()
            or needle in str(ev.get("summary", "")).lower()
        ]
        self._evidence_table.setRowCount(len(rows))
        for idx, ev_obj in enumerate(rows):
            vals = (
                str(ev_obj.get("originating_agent", "—")),
                str(ev_obj.get("step", "—")),
                str(ev_obj.get("evidence_id", "")),
                str(ev_obj.get("source_type", "")),
                str(ev_obj.get("source_id", "—")),
                str(ev_obj.get("summary", "")),
            )
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, ev_obj)
                self._evidence_table.setItem(idx, col, cell)
        if rows:
            self._evidence_table.selectRow(0)
        else:
            self._evidence_detail.setPlainText("0 traceable evidence items matched.")

    def _on_evidence_selected(self) -> None:
        sel = self._evidence_table.selectionModel().selectedRows()
        if not sel:
            return
        cell = self._evidence_table.item(sel[0].row(), 0)
        obj = cell.data(Qt.ItemDataRole.UserRole) if cell else {}
        if isinstance(obj, dict):
            self._evidence_detail.setPlainText(json.dumps(obj, indent=2))

    def _open_evidence_modal(self) -> None:
        sel = self._evidence_table.selectionModel().selectedRows()
        if not sel:
            return
        cell = self._evidence_table.item(sel[0].row(), 0)
        obj = cell.data(Qt.ItemDataRole.UserRole) if cell else {}
        if isinstance(obj, dict) and obj:
            _EvidenceItemDialog(obj, parent=self).exec()

    def _compare_investigations(self) -> None:
        id_a = self._cmp_a_combo.currentData()
        id_b = self._cmp_b_combo.currentData()
        if id_a is None or id_b is None:
            self._cmp_summary.setPlainText("Need at least two persisted investigations to compare.")
            return
        rec_a = self._service.get_investigation(int(id_a))
        rec_b = self._service.get_investigation(int(id_b))
        if rec_a is None or rec_b is None:
            return

        ent_a = {
            str(e.get("entity", ""))
            for e in _safe_json(getattr(rec_a, "correlated_entities_json", "[]"), [])
            if isinstance(e, dict) and e.get("entity")
        }
        ent_b = {
            str(e.get("entity", ""))
            for e in _safe_json(getattr(rec_b, "correlated_entities_json", "[]"), [])
            if isinstance(e, dict) and e.get("entity")
        }
        shared_entities = sorted(ent_a & ent_b)

        rows = [
            ("Investigation UID", rec_a.investigation_uid, rec_b.investigation_uid),
            ("Title", rec_a.title, rec_b.title),
            ("Preset / Mode", rec_a.request_type, rec_b.request_type),
            ("Status", rec_a.status.upper(), rec_b.status.upper()),
            (
                "Steps Executed",
                f"{rec_a.steps_executed}/{rec_a.max_steps}",
                f"{rec_b.steps_executed}/{rec_b.max_steps}",
            ),
            (
                "Duration",
                f"{rec_a.duration_sec:.2f}s" if rec_a.duration_sec is not None else "—",
                f"{rec_b.duration_sec:.2f}s" if rec_b.duration_sec is not None else "—",
            ),
            (
                "ML Model Used",
                f"{rec_a.model_name or 'None'} {rec_a.model_version or ''}".strip(),
                f"{rec_b.model_name or 'None'} {rec_b.model_version or ''}".strip(),
            ),
            ("Flows Evaluated", str(rec_a.evaluated_flow_count), str(rec_b.evaluated_flow_count)),
            (
                "Suspicious Flows",
                str(rec_a.suspicious_flow_count),
                str(rec_b.suspicious_flow_count),
            ),
            ("Findings", str(rec_a.findings_count), str(rec_b.findings_count)),
            ("Evidence Items", str(rec_a.evidence_count), str(rec_b.evidence_count)),
            ("Recommendations", str(rec_a.recommendations_count), str(rec_b.recommendations_count)),
            (
                "Shared Entities",
                ", ".join(shared_entities) if shared_entities else "None",
                ", ".join(shared_entities) if shared_entities else "None",
            ),
        ]
        self._cmp_table.setRowCount(len(rows))
        for idx, (label, val_a, val_b) in enumerate(rows):
            self._cmp_table.setItem(idx, 0, QTableWidgetItem(label))
            self._cmp_table.setItem(idx, 1, QTableWidgetItem(val_a))
            self._cmp_table.setItem(idx, 2, QTableWidgetItem(val_b))

        self._cmp_summary.setPlainText(
            f"=== {rec_a.investigation_uid} Summary ===\n{rec_a.consolidated_summary}\n\n"
            f"=== {rec_b.investigation_uid} Summary ===\n{rec_b.consolidated_summary}"
        )

    def _render_recommendations(self) -> None:
        self._recs_table.setRowCount(len(self._current_recommendations))
        for idx, rec in enumerate(self._current_recommendations):
            meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
            policy = str(meta.get("automation_policy", "ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED"))
            vals = (
                str(rec.get("severity", "info")).upper(),
                str(rec.get("title", "")),
                policy,
                ", ".join(str(r) for r in rec.get("evidence_refs", [])),
                str(rec.get("recommended_next_step") or rec.get("description", "")),
            )
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, rec)
                self._recs_table.setItem(idx, col, cell)
        if self._current_recommendations:
            self._recs_table.selectRow(0)
        else:
            self._rec_detail.setPlainText("0 defensive recommendations generated.")

    def _on_rec_selected(self) -> None:
        sel = self._recs_table.selectionModel().selectedRows()
        if not sel:
            return
        cell = self._recs_table.item(sel[0].row(), 0)
        obj = cell.data(Qt.ItemDataRole.UserRole) if cell else {}
        if isinstance(obj, dict):
            self._rec_detail.setPlainText(
                f"Policy: ADVISORY ONLY — HUMAN APPROVAL REQUIRED (Auto-executed: False)\n"
                f"Reasoning: {obj.get('reasoning', '')}\n"
                f"Action Plan: {obj.get('recommended_next_step', obj.get('description', ''))}"
            )

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Refresh local context counts & investigation history on navigation."""
        del snapshot
        self._refresh_context_banner()
        self._reload_history(load_latest=False)
        self._reload_correlation_runs()
        self._refresh_incident_handoff_controls()

    def _refresh_incident_handoff_controls(self) -> None:
        self._existing_incident_combo.clear()
        if self._incident_service is None:
            self._create_incident_btn.setEnabled(False)
            self._link_incident_btn.setEnabled(False)
            return
        has_sel = self._selected_investigation_id is not None
        self._create_incident_btn.setEnabled(has_sel)
        incidents = self._incident_service.list_incidents(limit=50)
        for inc in incidents:
            self._existing_incident_combo.addItem(
                f"#{inc.id} · {inc.incident_uid} ({inc.status} · {inc.severity})",
                inc.id,
            )
        self._link_incident_btn.setEnabled(has_sel and bool(incidents))

    def _on_create_incident_clicked(self) -> None:
        if self._incident_service is None or self._selected_investigation_id is None:
            return
        try:
            out = self._incident_service.create_from_investigation(
                IncidentFromInvestigationRequest(
                    investigation_id=self._selected_investigation_id,
                    severity=self._inc_sev_combo.currentData(),
                )
            )
            inc = out["incident"]
            self._incident_handoff_lbl.setText(
                f"Created {inc.incident_uid} ({inc.confirmation_state}, "
                f"{out['evidence_added']} evidence items)"
            )
            self._refresh_incident_handoff_controls()
            self.incident_created.emit()
        except Exception as exc:
            self._incident_handoff_lbl.setText(f"Incident error: {exc}")

    def _on_link_to_incident_clicked(self) -> None:
        if self._incident_service is None or self._selected_investigation_id is None:
            return
        inc_id = self._existing_incident_combo.currentData()
        if inc_id is None:
            return
        try:
            out = self._incident_service.link_investigation(
                int(inc_id), self._selected_investigation_id
            )
            inc = out["incident"]
            self._incident_handoff_lbl.setText(
                f"Linked to {inc.incident_uid} (+{out['evidence_added']} evidence items)"
            )
            self.incident_created.emit()
        except Exception as exc:
            self._incident_handoff_lbl.setText(f"Link error: {exc}")

    # ------------------------------------------------------------------
    # Phase 9.3 & 9.5 Correlated Event Timeline & Entity Relationships
    # ------------------------------------------------------------------

    def _build_correlation_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        ctrl_panel = GlassPanel(
            "Cross-Source Event Correlation (Flows · CSVs · Logs · Investigations · TI)",
            badge_text="NON-CAUSAL CORRELATOR",
            badge_variant="info",
        )
        ctrl = QHBoxLayout()
        ctrl.setSpacing(8)
        ctrl.addWidget(QLabel("Time Window (s):"))
        self._corr_win_spin = QSpinBox()
        self._corr_win_spin.setRange(30, 86_400)
        self._corr_win_spin.setValue(300)
        ctrl.addWidget(self._corr_win_spin)

        self._run_corr_btn = GlassButton(
            "Run Event Correlation", variant="primary", icon_name="investigation"
        )
        self._run_corr_btn.setEnabled(self._correlation_service is not None)
        self._run_corr_btn.clicked.connect(self._on_run_correlation)
        ctrl.addWidget(self._run_corr_btn)

        self._cancel_corr_btn = GlassButton("Cancel", variant="danger", icon_name="cancel")
        self._cancel_corr_btn.setEnabled(False)
        self._cancel_corr_btn.clicked.connect(
            lambda: self._corr_worker.request_cancel() if self._corr_worker else None
        )
        ctrl.addWidget(self._cancel_corr_btn)

        self._sync_assets_btn = GlassButton("Sync Asset Graph", variant="secondary")
        self._sync_assets_btn.setEnabled(self._asset_service is not None)
        self._sync_assets_btn.clicked.connect(self._on_sync_assets_clicked)
        ctrl.addWidget(self._sync_assets_btn)

        self._corr_status_lbl = QLabel(
            "Ready — run correlation & asset inventory across local telemetry."
        )
        self._corr_status_lbl.setObjectName("MutedText")
        ctrl.addWidget(self._corr_status_lbl, 1)
        ctrl_panel.body_layout.addLayout(ctrl)
        layout.addWidget(ctrl_panel)

        self._rel_graph = RelationshipGraphWidget()
        layout.addWidget(self._rel_graph)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self._corr_clusters_table = GlassTable(
            0,
            6,
            headers=["Cluster UID", "Rule", "Indicator", "Severity", "Corr Conf", "Explanation"],
        )
        self._corr_clusters_table.setSortingEnabled(True)
        self._corr_clusters_table.setMinimumHeight(180)
        splitter.addWidget(self._corr_clusters_table)

        self._corr_timeline_table = GlassTable(
            0,
            4,
            headers=["Timestamp UTC", "Source", "Ref", "Event Summary"],
        )
        self._corr_timeline_table.setMinimumHeight(180)
        splitter.addWidget(self._corr_timeline_table)
        layout.addWidget(splitter, 1)
        return tab

    def _on_sync_assets_clicked(self) -> None:
        if self._asset_service is None:
            return
        res = self._asset_service.sync_inventory_from_telemetry(
            flow_limit=400, investigation_id=self._selected_investigation_id
        )
        graph = self._asset_service.get_entity_graph_payload(limit=35)
        nodes = graph.get("nodes") or []
        edges = [(e["source"], e["target"], e["label"]) for e in (graph.get("edges") or [])]
        if nodes:
            self._rel_graph.set_graph(nodes, edges)
        self._corr_status_lbl.setText(
            f"Asset inventory synced: +{res['entities_created']} new, "
            f"{res['entities_updated']} updated, {res['relations_added']} edges."
        )
        self.investigation_updated.emit()

    def _on_run_correlation(self) -> None:
        if self._correlation_service is None or self._corr_worker is not None:
            return
        self._run_corr_btn.setEnabled(False)
        self._cancel_corr_btn.setEnabled(True)
        self._corr_status_lbl.setText("Normalizing events and running correlation rules...")
        worker = CorrelationWorker(
            self._correlation_service,
            window_sec=int(self._corr_win_spin.value()),
        )
        self._corr_worker = worker
        worker.completed.connect(self._on_corr_completed)
        worker.failed.connect(
            lambda err: self._corr_status_lbl.setText(f"Correlation failed: {err}")
        )
        worker.finished.connect(self._on_corr_finished)
        self._workers.start_worker(worker)

    def _on_corr_completed(self, summary: dict) -> None:
        self._corr_status_lbl.setText(summary.get("summary", "Correlation completed."))
        self._render_correlation_result(summary)
        self._reload_correlation_runs()

    def _on_corr_finished(self) -> None:
        self._corr_worker = None
        self._run_corr_btn.setEnabled(self._correlation_service is not None)
        self._cancel_corr_btn.setEnabled(False)

    def _reload_correlation_runs(self) -> None:
        if self._correlation_service is None:
            return
        runs = self._correlation_service.list_runs(limit=1)
        if not runs:
            return
        latest = runs[0]
        clusters = _safe_json(latest.clusters_json, [])
        timeline = _safe_json(latest.timeline_json, [])
        self._render_correlation_result(
            {"clusters": clusters, "timeline": timeline, "summary": latest.summary}
        )

    def _render_correlation_result(self, payload: dict[str, Any]) -> None:
        clusters = payload.get("clusters") or []
        timeline = payload.get("timeline") or []

        self._corr_clusters_table.setSortingEnabled(False)
        self._corr_clusters_table.setRowCount(len(clusters))
        for idx, cl in enumerate(clusters):
            vals = [
                str(cl.get("cluster_uid", "")),
                str(cl.get("rule_id", "")),
                str(cl.get("primary_indicator", "")),
                str(cl.get("severity", "medium")).upper(),
                f"{float(cl.get('correlation_confidence', 0.0)):.2f}",
                str(cl.get("explanation", "")),
            ]
            for c_idx, txt in enumerate(vals):
                self._corr_clusters_table.setItem(idx, c_idx, QTableWidgetItem(txt))
        self._corr_clusters_table.setSortingEnabled(True)

        self._corr_timeline_table.setRowCount(len(timeline))
        for idx, ev in enumerate(timeline):
            vals = [
                str(ev.get("timestamp", "")),
                str(ev.get("source_type", "")),
                str(ev.get("source_ref", "")),
                str(ev.get("summary", "")),
            ]
            for c_idx, txt in enumerate(vals):
                self._corr_timeline_table.setItem(idx, c_idx, QTableWidgetItem(txt))

    def _update_relationship_graph(self, rec: Any, corr_entities: list[dict[str, Any]]) -> None:
        if not hasattr(self, "_rel_graph"):
            return
        nodes: list[dict[str, Any]] = [
            {
                "id": rec.investigation_uid,
                "label": rec.investigation_uid,
                "kind": "investigation",
                "center": True,
            }
        ]
        edges: list[tuple[str, str, str]] = []
        for ent in corr_entities[:12]:
            if not isinstance(ent, dict) or not ent.get("entity"):
                continue
            eid = str(ent["entity"])
            kind = "flow" if eid.startswith("flow#") else "entity"
            nodes.append({"id": eid, "label": eid, "kind": kind})
            srcs = ent.get("sources") or []
            edges.append((rec.investigation_uid, eid, ",".join(str(s)[:6] for s in srcs[:2])))
        self._rel_graph.set_graph(nodes, edges)
