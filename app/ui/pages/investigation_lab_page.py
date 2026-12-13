"""Phase 5 Investigation Lab desktop workspace powered by LangGraph orchestration."""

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
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.config.logging_config import get_logger
from app.orchestration.schemas import InvestigationRequest
from app.services.orchestration_service import OrchestrationService
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.metric_card import MetricCard
from app.ui.components.section_panel import SectionPanel
from app.ui.components.status_badge import StatusBadge
from app.ui.pages.base_page import BasePage
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS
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


class InvestigationLabPage(BasePage):
    """Coordinated LangGraph investigation control plane and evidence explorer."""

    investigation_updated = Signal()

    def __init__(
        self,
        orchestration_service: OrchestrationService,
        worker_coordinator: WorkerCoordinator,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._service = orchestration_service
        self._workers = worker_coordinator
        self._active_worker: OrchestrationWorker | None = None
        self._metric_cards: dict[str, MetricCard] = {}
        self._current_findings: list[dict[str, Any]] = []
        self._current_evidence: list[dict[str, Any]] = []
        self._current_recommendations: list[dict[str, Any]] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        container = QWidget()
        container.setMinimumWidth(0)
        self._root_layout = QVBoxLayout(container)
        self._root_layout.setContentsMargins(18, 16, 18, 18)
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

        layout.addWidget(StatusBadge("PHASE 5 · LANGGRAPH", "live"))
        note = QLabel(
            "Supervisor-led LangGraph StateGraph dynamically routes AEGIS's 6 defensive agents, "
            "skips missing prerequisites, enforces step/timeout limits, and traces every claim "
            "back to originating evidence. Advisory recommendations require human approval."
        )
        note.setObjectName("MutedText")
        note.setWordWrap(True)
        layout.addWidget(note, 1)

        refresh_btn = QPushButton("Refresh Context")
        refresh_btn.setObjectName("SecondaryButton")
        refresh_btn.setIcon(render_svg_icon("investigation", COLORS["accent_blue"], size=14))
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
            card = MetricCard(label, value, detail, state="standby", is_demo=is_demo)
            self._metric_cards[key] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)
        self._root_layout.addLayout(grid)

    def _build_launcher_panel(self) -> None:
        panel = SectionPanel(
            "Coordinated Investigation Launcher",
            badge_text="SUPERVISOR ROUTING",
            badge_variant="info",
        )
        form_row = QHBoxLayout()
        form_row.setSpacing(8)

        self._title_edit = QLineEdit("Coordinated Threat Investigation")
        self._title_edit.setPlaceholderText("Investigation title...")

        self._mode_combo = QComboBox()
        self._mode_combo.addItem("Full Investigation", "full_investigation")
        self._mode_combo.addItem("Network Triage", "network_triage")
        self._mode_combo.addItem("ML Threat Audit", "ml_threat_audit")
        self._mode_combo.addItem("Log Security Audit", "log_audit")
        self._mode_combo.addItem("IOC Enrichment", "ioc_enrichment")

        self._focus_edit = QLineEdit()
        self._focus_edit.setPlaceholderText(
            "Optional target IPs / focus indicator (comma-separated)..."
        )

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
        form_row.addWidget(self._max_steps_spin)
        form_row.addWidget(self._timeout_spin)
        panel.body_layout.addLayout(form_row)

        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)

        self._second_pass_cb = QCheckBox("Adaptive 2nd-Pass IOC Check")
        self._second_pass_cb.setChecked(True)
        self._use_llm_cb = QCheckBox("Optional Ollama Synthesis")

        self._context_badge = StatusBadge("CONTEXT", "info")
        self._context_lbl = QLabel("")
        self._context_lbl.setObjectName("MutedText")

        self._cancel_btn = QPushButton("Cancel")
        self._cancel_btn.setObjectName("SecondaryButton")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)

        self._launch_btn = QPushButton("Launch Investigation")
        self._launch_btn.setIcon(render_svg_icon("investigation", COLORS["bg_window"], size=14))
        self._launch_btn.clicked.connect(self._on_launch_clicked)

        ctrl_row.addWidget(self._second_pass_cb)
        ctrl_row.addWidget(self._use_llm_cb)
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
        prog_row.addWidget(self._progress_bar, 1)
        prog_row.addWidget(self._progress_lbl, 2)
        panel.body_layout.addLayout(prog_row)

        self._root_layout.addWidget(panel)

    def _build_tabs(self) -> None:
        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_workspace_tab(), "Orchestration & Evidence")
        self._tabs.addTab(self._build_history_tab(), "Investigation History")
        self._root_layout.addWidget(self._tabs, 1)

    def _build_workspace_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        splitter = QSplitter(Qt.Orientation.Vertical)
        layout.addWidget(splitter, 1)

        # Top: Execution Timeline & Supervisor Routing Decisions
        tl_panel = SectionPanel(
            "Agent Execution Timeline & Supervisor Decisions",
            badge_text="STATEGRAPH TRACE",
            badge_variant="live",
        )
        self._timeline_table = QTableWidget(0, 7)
        self._timeline_table.setHorizontalHeaderLabels(
            ["Step", "Node", "Status", "Findings", "Evidence", "Duration", "Routing / Outcome"]
        )
        self._timeline_table.verticalHeader().setVisible(False)
        self._timeline_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._timeline_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._timeline_table.setMinimumHeight(140)
        t_hdr = self._timeline_table.horizontalHeader()
        for col in (0, 1, 2, 3, 4, 5):
            t_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        t_hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        tl_panel.body_layout.addWidget(self._timeline_table, 1)
        splitter.addWidget(tl_panel)

        # Bottom: Findings, Provenance, Recommendations & Summary sub-tabs
        self._detail_tabs = QTabWidget()
        self._detail_tabs.addTab(self._build_summary_subtab(), "Consolidated Summary & Gaps")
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

    def _build_findings_subtab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 8, 6, 6)
        layout.setSpacing(6)

        self._finding_filter = QLineEdit()
        self._finding_filter.setPlaceholderText("Filter findings by agent, severity, or title...")
        self._finding_filter.textChanged.connect(self._render_findings)
        layout.addWidget(self._finding_filter)

        self._findings_table = QTableWidget(0, 6)
        self._findings_table.setHorizontalHeaderLabels(
            ["Origin Agent", "Severity", "Confidence", "Category", "Title", "Evidence Refs"]
        )
        self._findings_table.verticalHeader().setVisible(False)
        self._findings_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._findings_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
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

        self._evidence_filter = QLineEdit()
        self._evidence_filter.setPlaceholderText("Filter evidence by originating agent or ID...")
        self._evidence_filter.textChanged.connect(self._render_evidence)
        layout.addWidget(self._evidence_filter)

        self._evidence_table = QTableWidget(0, 6)
        self._evidence_table.setHorizontalHeaderLabels(
            ["Origin Agent", "Step", "Evidence ID", "Source Type", "Source ID", "Summary"]
        )
        self._evidence_table.verticalHeader().setVisible(False)
        self._evidence_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._evidence_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        hdr = self._evidence_table.horizontalHeader()
        for col in (0, 1, 2, 3, 4):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self._evidence_table.itemSelectionChanged.connect(self._on_evidence_selected)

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

        self._recs_table = QTableWidget(0, 5)
        self._recs_table.setHorizontalHeaderLabels(
            ["Severity", "Recommendation", "Policy", "Evidence Refs", "Reasoning & Next Steps"]
        )
        self._recs_table.verticalHeader().setVisible(False)
        self._recs_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._recs_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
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

        self._history_table = QTableWidget(0, 8)
        self._history_table.setHorizontalHeaderLabels(
            ["ID", "UID", "Started UTC", "Title", "Mode", "Status", "Steps", "Duration"]
        )
        self._history_table.verticalHeader().setVisible(False)
        self._history_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._history_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._history_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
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

    # ------------------------------------------------------------------
    # Actions & Worker Lifecycle
    # ------------------------------------------------------------------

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
        try:
            request = InvestigationRequest(
                title=title,
                request_type=self._mode_combo.currentData(),
                focus_indicator=indicators[0] if indicators else "",
                indicators=indicators,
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
        records = self._service.list_investigations(limit=50)
        completed_count = sum(1 for r in records if r.status == "completed")
        self._metric_cards["total_inv"].update_data(
            str(len(records)),
            f"{completed_count} completed",
            state="active" if records else "standby",
            is_demo=False,
        )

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

        target = None
        if focus_id is not None:
            target = self._service.get_investigation(focus_id)
        elif load_latest and records:
            target = records[0]

        if target is not None:
            self._display_investigation(target)
        elif not records:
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
        self._empty_notice.setVisible(False)
        sequence = _safe_json(rec.execution_sequence_json, [])
        decisions = _safe_json(rec.supervisor_decisions_json, [])
        self._current_findings = _safe_json(rec.correlated_findings_json, [])
        self._current_evidence = _safe_json(rec.evidence_refs_json, [])
        self._current_recommendations = _safe_json(rec.recommendations_json, [])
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

        summary_lines = [
            f"UID: {rec.investigation_uid} | Title: {rec.title} | Mode: {rec.request_type}",
            f"Status: {rec.status.upper()} | Steps: {rec.steps_executed}/{rec.max_steps} | "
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

        self._render_findings()
        self._render_evidence()
        self._render_recommendations()

        st_upper = rec.status.upper()
        st_color = (
            "active"
            if rec.status == "completed"
            else "error"
            if rec.status in {"failed", "timed_out"}
            else "standby"
        )
        self._metric_cards["latest_status"].update_data(
            st_upper, rec.investigation_uid, state=st_color, is_demo=False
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
