"""Phase 4 AI Agents desktop workspace for individual defensive agent inspection & execution."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.agents.schemas import AgentInput, AgentMetadata
from app.config.logging_config import get_logger
from app.services.agent_service import AgentService
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.metric_card import MetricCard
from app.ui.components.section_panel import SectionPanel
from app.ui.components.status_badge import StatusBadge
from app.ui.pages.base_page import BasePage
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS
from app.workers.agent_workers import AgentExecutionWorker
from app.workers.ingestion_workers import WorkerCoordinator

logger = get_logger("ui.ai_agents")


def _safe_json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


class AIAgentsPage(BasePage):
    """Operational Phase 4 workstation for executing and auditing individual AI agents."""

    agents_updated = Signal()

    def __init__(
        self,
        agent_service: AgentService,
        worker_coordinator: WorkerCoordinator,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._service = agent_service
        self._workers = worker_coordinator
        self._agents: list[AgentMetadata] = self._service.list_agents()
        self._agents_by_id: dict[str, AgentMetadata] = {m.agent_id: m for m in self._agents}
        self._selected_agent_id: str = self._agents[0].agent_id if self._agents else ""
        self._active_worker: AgentExecutionWorker | None = None
        self._metric_cards: dict[str, MetricCard] = {}
        self._current_findings: list[dict[str, Any]] = []
        self._current_evidence: list[dict[str, Any]] = []
        self._runs_cache: list[Any] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        container = QWidget()
        container.setMinimumWidth(0)
        self._root_layout = QVBoxLayout(container)
        self._root_layout.setContentsMargins(20, 18, 20, 20)
        self._root_layout.setSpacing(14)
        scroll.setWidget(container)

        self._build_header_strip()
        self._build_metric_row()
        self._build_service_banner()
        self._build_tabs()

        if self._selected_agent_id:
            self._select_agent(self._selected_agent_id)
        self._reload_runs()

    def _build_header_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("HeaderStrip")
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(12)

        badge = StatusBadge("PHASE 4 · INDIVIDUAL AGENTS", "live")
        layout.addWidget(badge)

        note = QLabel(
            "6 independent defensive agents operate over local SQLite telemetry, ML models, "
            "rotating logs, and offline Threat Intelligence feeds. Zero automated blocking or "
            "multi-agent LangGraph orchestration runs in Phase 4."
        )
        note.setObjectName("MutedText")
        note.setWordWrap(True)
        layout.addWidget(note, 1)

        self._check_llm_btn = QPushButton("Check Ollama")
        self._check_llm_btn.setObjectName("SecondaryButton")
        self._check_llm_btn.setIcon(render_svg_icon("agents", COLORS["accent_blue"], size=14))
        self._check_llm_btn.clicked.connect(self._on_check_ollama_clicked)
        layout.addWidget(self._check_llm_btn)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.setObjectName("SecondaryButton")
        refresh_btn.setIcon(render_svg_icon("logs", COLORS["text_primary"], size=14))
        refresh_btn.clicked.connect(lambda: self._reload_runs())
        layout.addWidget(refresh_btn)

        self._root_layout.addWidget(strip)

    def _build_metric_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(10)
        defs = (
            (
                "agents_total",
                "Registered Agents",
                str(len(self._agents)),
                "Read-only defensive roles",
                False,
            ),
            (
                "llm_status",
                "Local Ollama LLM",
                "FALLBACK READY",
                "Deterministic rules always active",
                False,
            ),
            ("runs_total", "Persisted Runs", "0", "SQLite agent_runs audit log", False),
            ("latest_findings", "Inspected Findings", "0", "Selected run output", False),
            ("latest_evidence", "Traceable Evidence", "0", "Auditable source references", False),
        )
        for col, (key, label, value, detail, is_demo) in enumerate(defs):
            card = MetricCard(
                label, value, detail, state="active" if col == 0 else "standby", is_demo=is_demo
            )
            self._metric_cards[key] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)
        self._root_layout.addLayout(grid)

    def _build_service_banner(self) -> None:
        self._banner_frame = QFrame()
        self._banner_frame.setObjectName("HeaderStrip")
        banner_layout = QHBoxLayout(self._banner_frame)
        banner_layout.setContentsMargins(12, 8, 12, 8)
        banner_layout.setSpacing(10)

        self._banner_badge = StatusBadge("DETERMINISTIC FALLBACK", "info")
        self._banner_label = QLabel(
            "Local LLM synthesis is optional. When Ollama is disabled or offline, every agent "
            "executes deterministically using verified local data without fabricating findings."
        )
        self._banner_label.setObjectName("MutedText")
        self._banner_label.setWordWrap(True)

        banner_layout.addWidget(self._banner_badge)
        banner_layout.addWidget(self._banner_label, 1)
        self._root_layout.addWidget(self._banner_frame)

    def _build_tabs(self) -> None:
        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_workbench_tab(), "Agent Workbench")
        self._tabs.addTab(self._build_history_tab(), "Execution History")
        self._root_layout.addWidget(self._tabs, 1)

    def _build_workbench_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        layout.addWidget(splitter, 1)

        # Left Pane: Agent Roster
        roster_panel = SectionPanel(
            "Security Agents Roster",
            badge_text=f"{len(self._agents)} MODULAR",
            badge_variant="info",
        )
        self._roster_table = QTableWidget(len(self._agents), 3)
        self._roster_table.setHorizontalHeaderLabels(["Agent", "Last Status", "Findings"])
        self._roster_table.verticalHeader().setVisible(False)
        self._roster_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._roster_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._roster_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._roster_table.setMinimumWidth(260)
        r_hdr = self._roster_table.horizontalHeader()
        r_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        r_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        r_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        for row_idx, meta in enumerate(self._agents):
            item = QTableWidgetItem(meta.name)
            item.setData(Qt.ItemDataRole.UserRole, meta.agent_id)
            self._roster_table.setItem(row_idx, 0, item)
            self._roster_table.setItem(row_idx, 1, QTableWidgetItem("IDLE"))
            self._roster_table.setItem(row_idx, 2, QTableWidgetItem("—"))
        self._roster_table.itemSelectionChanged.connect(self._on_roster_selection_changed)
        roster_panel.body_layout.addWidget(self._roster_table, 1)
        splitter.addWidget(roster_panel)

        # Right Pane: Selected Agent Detail, Controls & Inspector
        detail_container = QWidget()
        detail_layout = QVBoxLayout(detail_container)
        detail_layout.setContentsMargins(0, 0, 0, 0)
        detail_layout.setSpacing(10)

        # Detail + Controls Card
        ctrl_panel = SectionPanel(
            "Agent Configuration & Execution",
            badge_text="ADVISORY / READ-ONLY",
            badge_variant="live",
        )
        self._agent_title_lbl = QLabel("Select an agent")
        self._agent_title_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
        self._agent_desc_lbl = QLabel("")
        self._agent_desc_lbl.setObjectName("MutedText")
        self._agent_desc_lbl.setWordWrap(True)
        self._agent_sources_lbl = QLabel("")
        self._agent_sources_lbl.setObjectName("MutedText")
        ctrl_panel.body_layout.addWidget(self._agent_title_lbl)
        ctrl_panel.body_layout.addWidget(self._agent_desc_lbl)
        ctrl_panel.body_layout.addWidget(self._agent_sources_lbl)

        # Action Toolbar
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self._use_llm_cb = QCheckBox("Optional Ollama Synthesis")
        self._llm_model_combo = QComboBox()
        self._llm_model_combo.setEditable(True)
        self._llm_model_combo.addItem("llama3.2")
        self._llm_model_combo.setMinimumWidth(140)

        self._run_btn = QPushButton("Run Selected Agent")
        self._run_btn.setObjectName("PrimaryButton")
        self._run_btn.setIcon(render_svg_icon("agents", "#FFFFFF", size=14))
        self._run_btn.clicked.connect(self._on_run_agent_clicked)

        self._cancel_btn = QPushButton("Cancel")
        self._cancel_btn.setObjectName("DangerButton")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)

        self._reset_params_btn = QPushButton("Reset Params")
        self._reset_params_btn.setObjectName("SecondaryButton")
        self._reset_params_btn.clicked.connect(self._on_reset_params_clicked)

        btn_row.addWidget(self._use_llm_cb)
        btn_row.addWidget(self._llm_model_combo)
        btn_row.addStretch(1)
        btn_row.addWidget(self._reset_params_btn)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._run_btn)
        ctrl_panel.body_layout.addLayout(btn_row)

        # Progress & Parameter JSON
        prog_row = QHBoxLayout()
        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_lbl = QLabel("Idle — ready to execute agent.")
        self._progress_lbl.setObjectName("MutedText")
        prog_row.addWidget(self._progress_bar, 1)
        prog_row.addWidget(self._progress_lbl, 2)
        ctrl_panel.body_layout.addLayout(prog_row)

        param_lbl = QLabel("Execution Parameters (JSON):")
        param_lbl.setObjectName("MutedText")
        self._params_editor = QPlainTextEdit()
        self._params_editor.setMaximumHeight(96)
        self._params_editor.setPlaceholderText("{}")
        ctrl_panel.body_layout.addWidget(param_lbl)
        ctrl_panel.body_layout.addWidget(self._params_editor)

        detail_layout.addWidget(ctrl_panel)

        # Output Sub-Tabs
        self._output_tabs = QTabWidget()
        self._output_tabs.addTab(self._build_summary_output_tab(), "Summary · Reasoning")
        self._output_tabs.addTab(self._build_findings_output_tab(), "Findings")
        self._output_tabs.addTab(self._build_evidence_output_tab(), "Traceable Evidence")
        self._output_tabs.addTab(self._build_raw_io_tab(), "Input · Metrics JSON")
        detail_layout.addWidget(self._output_tabs, 1)

        splitter.addWidget(detail_container)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 5)
        return tab

    def _build_summary_output_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(8)

        self._empty_output_notice = EmptyStateWidget(
            "No Execution Output Selected",
            (
                "Run an individual agent above or select a historical execution in History "
                "to inspect verified reasoning steps, findings, and evidence."
            ),
            badge_text="READY",
            badge_variant="info",
        )
        layout.addWidget(self._empty_output_notice)

        self._summary_text = QPlainTextEdit()
        self._summary_text.setReadOnly(True)
        self._summary_text.setMinimumHeight(110)

        reason_lbl = QLabel("Ordered Reasoning & Audit Trail:")
        reason_lbl.setObjectName("MutedText")
        self._reasoning_text = QPlainTextEdit()
        self._reasoning_text.setReadOnly(True)
        self._reasoning_text.setMinimumHeight(120)

        layout.addWidget(self._summary_text)
        layout.addWidget(reason_lbl)
        layout.addWidget(self._reasoning_text, 1)
        return page

    def _build_findings_output_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(8)

        filter_row = QHBoxLayout()
        self._finding_search = QLineEdit()
        self._finding_search.setPlaceholderText(
            "Filter findings by title, severity, or category..."
        )
        self._finding_search.textChanged.connect(self._render_findings_table)
        filter_row.addWidget(self._finding_search)
        layout.addLayout(filter_row)

        self._findings_table = QTableWidget(0, 5)
        self._findings_table.setHorizontalHeaderLabels(
            ["Severity", "Confidence", "Category", "Title", "Evidence Refs"]
        )
        self._findings_table.verticalHeader().setVisible(False)
        self._findings_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._findings_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._findings_table.setMinimumHeight(140)
        f_hdr = self._findings_table.horizontalHeader()
        f_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        f_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        f_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        f_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        f_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._findings_table.itemSelectionChanged.connect(self._on_finding_selected)

        self._finding_detail = QPlainTextEdit()
        self._finding_detail.setReadOnly(True)
        self._finding_detail.setMaximumHeight(120)

        layout.addWidget(self._findings_table, 2)
        layout.addWidget(self._finding_detail, 1)
        return page

    def _build_evidence_output_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(8)

        self._evidence_search = QLineEdit()
        self._evidence_search.setPlaceholderText(
            "Search evidence by ID, source type, or summary..."
        )
        self._evidence_search.textChanged.connect(self._render_evidence_table)
        layout.addWidget(self._evidence_search)

        self._evidence_table = QTableWidget(0, 5)
        self._evidence_table.setHorizontalHeaderLabels(
            ["Evidence ID", "Source Type", "Source ID", "Timestamp", "Summary"]
        )
        self._evidence_table.verticalHeader().setVisible(False)
        self._evidence_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._evidence_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._evidence_table.setMinimumHeight(140)
        e_hdr = self._evidence_table.horizontalHeader()
        e_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        e_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        e_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        e_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        e_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._evidence_table.itemSelectionChanged.connect(self._on_evidence_selected)

        self._evidence_detail = QPlainTextEdit()
        self._evidence_detail.setReadOnly(True)
        self._evidence_detail.setMaximumHeight(120)

        layout.addWidget(self._evidence_table, 2)
        layout.addWidget(self._evidence_detail, 1)
        return page

    def _build_raw_io_tab(self) -> QWidget:
        page = QWidget()
        layout = QHBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(8)

        self._raw_input_view = QPlainTextEdit()
        self._raw_input_view.setReadOnly(True)
        self._raw_metrics_view = QPlainTextEdit()
        self._raw_metrics_view.setReadOnly(True)

        layout.addWidget(self._raw_input_view, 1)
        layout.addWidget(self._raw_metrics_view, 1)
        return page

    def _build_history_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Filter Agent:"))
        self._history_filter = QComboBox()
        self._history_filter.addItem("All Agents", None)
        for meta in self._agents:
            self._history_filter.addItem(meta.name, meta.agent_id)
        self._history_filter.currentIndexChanged.connect(lambda: self._reload_runs())
        filter_row.addWidget(self._history_filter)
        filter_row.addStretch(1)
        layout.addLayout(filter_row)

        self._history_table = QTableWidget(0, 8)
        self._history_table.setHorizontalHeaderLabels(
            ["Run #", "Started UTC", "Agent", "Status", "Mode", "Findings", "Evidence", "Duration"]
        )
        self._history_table.verticalHeader().setVisible(False)
        self._history_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._history_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._history_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        h_hdr = self._history_table.horizontalHeader()
        for col in (0, 1, 3, 4, 5, 6, 7):
            h_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        h_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._history_table.itemSelectionChanged.connect(self._on_history_row_selected)
        layout.addWidget(self._history_table, 1)

        self._history_preview = QPlainTextEdit()
        self._history_preview.setReadOnly(True)
        self._history_preview.setMaximumHeight(130)
        layout.addWidget(self._history_preview)
        return tab

    # ------------------------------------------------------------------
    # Actions & Event Handlers
    # ------------------------------------------------------------------

    def _on_check_ollama_clicked(self) -> None:
        health = self._service.check_llm_status()
        if health.available:
            self._metric_cards["llm_status"].update_data(
                "OLLAMA READY",
                f"{len(health.models)} local model(s)",
                state="active",
                is_demo=False,
            )
            self._banner_badge.set_state("OLLAMA CONNECTED", "live")
            self._llm_model_combo.clear()
            for model_name in health.models:
                self._llm_model_combo.addItem(model_name)
            if not health.models:
                self._llm_model_combo.addItem("llama3.2")
        else:
            self._metric_cards["llm_status"].update_data(
                "UNAVAILABLE",
                "Fallback rules active",
                state="standby",
                is_demo=False,
            )
            self._banner_badge.set_state("DETERMINISTIC FALLBACK", "info")
        self._banner_label.setText(health.detail)

    def _on_roster_selection_changed(self) -> None:
        rows = self._roster_table.selectionModel().selectedRows()
        if not rows:
            return
        item = self._roster_table.item(rows[0].row(), 0)
        if item is not None:
            agent_id = item.data(Qt.ItemDataRole.UserRole)
            if agent_id:
                self._select_agent(str(agent_id))

    def _select_agent(self, agent_id: str) -> None:
        meta = self._agents_by_id.get(agent_id)
        if meta is None:
            return
        self._selected_agent_id = agent_id
        self._agent_title_lbl.setText(f"{meta.name}  —  {meta.role}")
        self._agent_desc_lbl.setText(meta.description)
        self._agent_sources_lbl.setText(
            f"Data Sources: {', '.join(meta.data_sources)}  |  Policy: {meta.defensive_policy}"
        )
        self._params_editor.setPlainText(json.dumps(meta.default_parameters, indent=2))

        self._roster_table.blockSignals(True)
        for idx in range(self._roster_table.rowCount()):
            cell = self._roster_table.item(idx, 0)
            if cell and cell.data(Qt.ItemDataRole.UserRole) == agent_id:
                self._roster_table.selectRow(idx)
                break
        self._roster_table.blockSignals(False)

        matching = [r for r in self._runs_cache if r.agent_id == agent_id]
        if matching:
            self._display_run_record(matching[0])
        else:
            self._clear_output_views()

    def select_and_prefill_agent(
        self, agent_id: str, parameters: dict[str, Any] | None = None
    ) -> None:
        """Select an agent and optionally populate custom JSON parameters cleanly."""
        self._select_agent(agent_id)
        if parameters is not None:
            meta = self._agents_by_id.get(agent_id)
            merged = dict(meta.default_parameters if meta else {})
            merged.update(parameters)
            self._params_editor.setPlainText(json.dumps(merged, indent=2))

    def _on_reset_params_clicked(self) -> None:
        meta = self._agents_by_id.get(self._selected_agent_id)
        if meta is not None:
            self._params_editor.setPlainText(json.dumps(meta.default_parameters, indent=2))

    def _on_run_agent_clicked(self) -> None:
        if not self._selected_agent_id or self._active_worker is not None:
            return
        raw_params = self._params_editor.toPlainText().strip() or "{}"
        try:
            params = json.loads(raw_params)
            if not isinstance(params, dict):
                raise ValueError("Parameters JSON must be an object/dictionary.")
        except Exception as exc:
            self._banner_badge.set_state("INVALID INPUT", "error")
            self._banner_label.setText(f"Parameter JSON error: {exc}")
            self._progress_lbl.setText(f"Invalid parameter JSON: {exc}")
            return

        agent_input = AgentInput(
            agent_id=self._selected_agent_id,
            parameters=params,
            use_llm=self._use_llm_cb.isChecked(),
            llm_model=self._llm_model_combo.currentText().strip() or None,
        )
        worker = AgentExecutionWorker(self._service, agent_input)
        self._active_worker = worker
        self._set_running_state(
            True, f"Running {self._agents_by_id[self._selected_agent_id].name}..."
        )

        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_worker_completed)
        worker.cancelled.connect(self._on_worker_cancelled)
        worker.failed.connect(self._on_worker_failed)
        worker.finished.connect(self._on_worker_finished)
        self._workers.start_worker(worker)

    def _on_cancel_clicked(self) -> None:
        if self._active_worker is not None:
            self._progress_lbl.setText("Cancelling agent execution...")
            self._active_worker.request_cancel()

    def _set_running_state(self, running: bool, message: str) -> None:
        self._run_btn.setEnabled(not running)
        self._cancel_btn.setEnabled(running)
        self._roster_table.setEnabled(not running)
        self._progress_lbl.setText(message)
        if running:
            self._progress_bar.setValue(5)

    def _on_worker_progress(self, pct: int, msg: str) -> None:
        self._progress_bar.setValue(pct)
        self._progress_lbl.setText(msg)

    def _on_worker_completed(self, payload: dict) -> None:
        self._progress_bar.setValue(100)
        res = payload.get("result", {})
        self._progress_lbl.setText(
            f"Completed ({res.get('execution_mode', 'deterministic_fallback')}) in "
            f"{res.get('duration_sec', 0.0):.2f}s"
        )
        self._banner_badge.set_state(
            "OLLAMA HYBRID" if res.get("llm_used") else "DETERMINISTIC FALLBACK",
            "live" if res.get("llm_used") else "info",
        )
        if res.get("llm_status_note"):
            self._banner_label.setText(str(res["llm_status_note"]))
        self._reload_runs(focus_run_id=payload.get("run_id"))
        self.agents_updated.emit()

    def _on_worker_cancelled(self, reason: str) -> None:
        self._progress_bar.setValue(0)
        self._progress_lbl.setText(f"Cancelled: {reason}")
        self._banner_badge.set_state("CANCELLED", "standby")
        self._banner_label.setText(reason)
        self._reload_runs()

    def _on_worker_failed(self, error_msg: str) -> None:
        self._progress_bar.setValue(0)
        self._progress_lbl.setText(f"Failed: {error_msg}")
        self._banner_badge.set_state("EXECUTION ERROR", "error")
        self._banner_label.setText(error_msg)
        self._reload_runs()

    def _on_worker_finished(self) -> None:
        self._active_worker = None
        self._run_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._roster_table.setEnabled(True)

    # ------------------------------------------------------------------
    # Rendering & Persistence Inspection
    # ------------------------------------------------------------------

    def _reload_runs(self, *, focus_run_id: int | None = None) -> None:
        all_runs = self._service.list_runs(limit=100)
        self._runs_cache = all_runs

        latest_by_agent: dict[str, Any] = {}
        for rec in all_runs:
            if rec.agent_id not in latest_by_agent:
                latest_by_agent[rec.agent_id] = rec

        for row_idx in range(self._roster_table.rowCount()):
            cell = self._roster_table.item(row_idx, 0)
            if cell is None:
                continue
            aid = str(cell.data(Qt.ItemDataRole.UserRole))
            rec = latest_by_agent.get(aid)
            self._roster_table.setItem(
                row_idx, 1, QTableWidgetItem(rec.status.upper() if rec else "IDLE")
            )
            self._roster_table.setItem(
                row_idx, 2, QTableWidgetItem(str(rec.findings_count) if rec else "—")
            )

        filter_aid = (
            self._history_filter.currentData() if hasattr(self, "_history_filter") else None
        )
        filtered = [r for r in all_runs if filter_aid is None or r.agent_id == filter_aid]

        self._history_table.setRowCount(len(filtered))
        for idx, rec in enumerate(filtered):
            ts = rec.started_at.strftime("%Y-%m-%d %H:%M:%S") if rec.started_at else "—"
            dur = f"{rec.duration_sec:.2f}s" if rec.duration_sec is not None else "—"
            row_vals = (
                str(rec.id),
                ts,
                rec.agent_name,
                rec.status.upper(),
                "Ollama" if rec.llm_used else "Fallback",
                str(rec.findings_count),
                str(rec.evidence_count),
                dur,
            )
            for col, val in enumerate(row_vals):
                item = QTableWidgetItem(val)
                item.setData(Qt.ItemDataRole.UserRole, rec.id)
                self._history_table.setItem(idx, col, item)

        self._metric_cards["runs_total"].update_data(
            str(len(all_runs)),
            f"{sum(1 for r in all_runs if r.status == 'completed')} completed",
            state="active" if all_runs else "standby",
            is_demo=False,
        )

        if focus_run_id is not None:
            rec = self._service.get_run(focus_run_id)
            if rec is not None:
                self._display_run_record(rec)
                return

        selected_latest = latest_by_agent.get(self._selected_agent_id)
        if selected_latest is not None:
            self._display_run_record(selected_latest)

    def _on_history_row_selected(self) -> None:
        rows = self._history_table.selectionModel().selectedRows()
        if not rows:
            return
        item = self._history_table.item(rows[0].row(), 0)
        if item is None:
            return
        run_id = item.data(Qt.ItemDataRole.UserRole)
        rec = self._service.get_run(int(run_id)) if run_id is not None else None
        if rec is None:
            return
        self._history_preview.setPlainText(
            f"Run #{rec.id} · {rec.agent_name} · {rec.status.upper()}\n"
            f"Summary: {rec.summary}\n"
            + (f"Error: {rec.error_message}\n" if rec.error_message else "")
        )
        self._display_run_record(rec)

    def _clear_output_views(self) -> None:
        self._empty_output_notice.setVisible(True)
        self._summary_text.clear()
        self._reasoning_text.clear()
        self._current_findings = []
        self._current_evidence = []
        self._findings_table.setRowCount(0)
        self._finding_detail.clear()
        self._evidence_table.setRowCount(0)
        self._evidence_detail.clear()
        self._raw_input_view.clear()
        self._raw_metrics_view.clear()
        self._metric_cards["latest_findings"].update_data(
            "0", "No run selected", state="standby", is_demo=False
        )
        self._metric_cards["latest_evidence"].update_data(
            "0", "No run selected", state="standby", is_demo=False
        )

    def _display_run_record(self, rec: Any) -> None:
        self._empty_output_notice.setVisible(False)
        warnings = _safe_json_loads(rec.warnings_json, [])
        reasoning = _safe_json_loads(rec.reasoning_json, [])
        self._current_findings = _safe_json_loads(rec.findings_json, [])
        self._current_evidence = _safe_json_loads(rec.evidence_json, [])
        input_obj = _safe_json_loads(rec.input_json, {})
        metrics_obj = _safe_json_loads(rec.metrics_json, {})

        lines = [
            f"Run #{rec.id} | Status: {rec.status.upper()} | Mode: {rec.execution_mode}",
            f"LLM Note: {rec.llm_status_note or 'Deterministic fallback'}",
            "",
            rec.summary or "",
        ]
        if rec.error_message:
            lines.extend(["", f"Error: {rec.error_message}"])
        if warnings:
            lines.extend(["", "Warnings:"] + [f"- {w}" for w in warnings])
        self._summary_text.setPlainText("\n".join(lines))

        self._reasoning_text.setPlainText(
            "\n".join(f"{idx}. {step}" for idx, step in enumerate(reasoning, start=1))
            if reasoning
            else "No reasoning steps recorded."
        )

        self._raw_input_view.setPlainText(json.dumps(input_obj, indent=2))
        self._raw_metrics_view.setPlainText(json.dumps(metrics_obj, indent=2))

        self._render_findings_table()
        self._render_evidence_table()

        self._metric_cards["latest_findings"].update_data(
            str(len(self._current_findings)),
            f"Run #{rec.id} ({rec.agent_id})",
            state="active" if self._current_findings else "standby",
            is_demo=False,
        )
        self._metric_cards["latest_evidence"].update_data(
            str(len(self._current_evidence)),
            f"Run #{rec.id} traceable artifacts",
            state="active" if self._current_evidence else "standby",
            is_demo=False,
        )

    def _render_findings_table(self) -> None:
        needle = self._finding_search.text().strip().lower()
        rows = [
            f
            for f in self._current_findings
            if not needle
            or needle in str(f.get("title", "")).lower()
            or needle in str(f.get("severity", "")).lower()
            or needle in str(f.get("category", "")).lower()
        ]
        self._findings_table.setRowCount(len(rows))
        for idx, item in enumerate(rows):
            vals = (
                str(item.get("severity", "info")).upper(),
                f"{float(item.get('confidence', 0.0)):.2f}",
                str(item.get("category", "")),
                str(item.get("title", "")),
                ", ".join(str(r) for r in item.get("evidence_refs", [])),
            )
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, item)
                self._findings_table.setItem(idx, col, cell)
        if rows:
            self._findings_table.selectRow(0)
        else:
            self._finding_detail.setPlainText(
                "0 findings matched for this execution/filter."
            )

    def _on_finding_selected(self) -> None:
        selected = self._findings_table.selectionModel().selectedRows()
        if not selected:
            return
        cell = self._findings_table.item(selected[0].row(), 0)
        if cell is None:
            return
        item = cell.data(Qt.ItemDataRole.UserRole) or {}
        self._finding_detail.setPlainText(
            f"Description: {item.get('description', '')}\n"
            f"Reasoning: {item.get('reasoning', '')}\n"
            f"Next Step: {item.get('recommended_next_step', '—')}"
        )

    def _render_evidence_table(self) -> None:
        needle = self._evidence_search.text().strip().lower()
        rows = [
            e
            for e in self._current_evidence
            if not needle
            or needle in str(e.get("evidence_id", "")).lower()
            or needle in str(e.get("source_type", "")).lower()
            or needle in str(e.get("summary", "")).lower()
        ]
        self._evidence_table.setRowCount(len(rows))
        for idx, item in enumerate(rows):
            vals = (
                str(item.get("evidence_id", "")),
                str(item.get("source_type", "")),
                str(item.get("source_id", "—")),
                str(item.get("timestamp") or "—"),
                str(item.get("summary", "")),
            )
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, item)
                self._evidence_table.setItem(idx, col, cell)
        if rows:
            self._evidence_table.selectRow(0)
        else:
            self._evidence_detail.setPlainText(
                "0 traceable evidence artifacts recorded for this execution/filter."
            )

    def _on_evidence_selected(self) -> None:
        selected = self._evidence_table.selectionModel().selectedRows()
        if not selected:
            return
        cell = self._evidence_table.item(selected[0].row(), 0)
        if cell is None:
            return
        item = cell.data(Qt.ItemDataRole.UserRole) or {}
        self._evidence_detail.setPlainText(json.dumps(item, indent=2))

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Refresh execution history when user navigates to AI Agents."""
        del snapshot
        self._reload_runs()
