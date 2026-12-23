"""Phase 7 Incident Reports desktop workspace for incident lifecycle & PDF/JSON export."""

from __future__ import annotations

import json
from datetime import UTC, datetime, time
from pathlib import Path
from typing import Any

from PySide6.QtCore import QDate, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.config.logging_config import get_logger
from app.incidents.schemas import (
    EPISTEMIC_TIER_LABELS,
    IncidentCreateRequest,
    IncidentNoteRequest,
    IncidentUpdateRequest,
)
from app.services.incident_service import IncidentService
from app.services.orchestration_service import OrchestrationService
from app.services.report_service import ReportService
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
from app.workers.incident_workers import ReportExportWorker
from app.workers.ingestion_workers import WorkerCoordinator

logger = get_logger("ui.incident_reports")


class _ManualIncidentDialog(GlassDialog):
    """Modal dialog for analyst-initiated manual incident documentation."""

    def __init__(self, parent=None) -> None:
        super().__init__(
            "Create Manual Security Incident",
            subtitle="Document an analyst-initiated incident case with full audit trail.",
            icon_name="reports",
            parent=parent,
        )
        self.setMinimumWidth(470)

        form = QFormLayout()
        self.title_edit = GlassInput("Concise incident title...")
        self.category_edit = GlassInput(text="Security Investigation")
        self.severity_combo = QComboBox()
        for sev in ("Critical", "High", "Medium", "Low", "Informational"):
            self.severity_combo.addItem(sev, sev)
        self.severity_combo.setCurrentText("Medium")

        self.confirm_combo = QComboBox()
        self.confirm_combo.addItem("Suspected (Unverified)", "Suspected")
        self.confirm_combo.addItem("Confirmed (Analyst Attested)", "Confirmed")

        self.analyst_edit = GlassInput(text="Local Analyst")
        self.desc_edit = QPlainTextEdit()
        self.desc_edit.setPlaceholderText("Narrative description & initial observations...")
        self.desc_edit.setMaximumHeight(110)

        form.addRow("Title:", self.title_edit)
        form.addRow("Category:", self.category_edit)
        form.addRow("Severity:", self.severity_combo)
        form.addRow("Confirmation:", self.confirm_combo)
        form.addRow("Analyst:", self.analyst_edit)
        form.addRow("Description:", self.desc_edit)
        self.body_layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.body_layout.addWidget(buttons)


class IncidentReportsPage(BasePage):
    """Centralized incident management, evidence traceability, and PDF/JSON reporting."""

    incidents_updated = Signal()

    def __init__(
        self,
        incident_service: IncidentService,
        report_service: ReportService,
        orchestration_service: OrchestrationService,
        worker_coordinator: WorkerCoordinator,
        risk_service: RiskScoringService | None = None,
        reports_dir: Path | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._incidents = incident_service
        self._reports = report_service
        self._orchestration = orchestration_service
        self._workers = worker_coordinator
        self._risk = risk_service
        self._reports_dir = reports_dir

        self._active_worker: ReportExportWorker | None = None
        self._current_incident_id: int | None = None
        self._current_bundle: dict[str, Any] | None = None
        self._metric_cards: dict[str, GlassCard] = {}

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
        self._build_workspace_splitter()

        self.reload_incidents(select_latest=True)

    def _build_header_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("HeaderStrip")
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(12)

        layout.addWidget(GlassBadge("PHASE 7 · INCIDENT REPORTS", "live"))
        note = QLabel(
            "Manage Suspected vs Confirmed incident lifecycles, inspect SHA-256 verified evidence "
            "separated from ML hypotheses, record notes, and export ReportLab PDF & JSON reports."
        )
        note.setObjectName("MutedText")
        note.setWordWrap(True)
        layout.addWidget(note, 1)

        new_btn = GlassButton("New Manual Incident", variant="primary", icon_name="reports")
        new_btn.clicked.connect(self._on_new_manual_clicked)
        layout.addWidget(new_btn)

        refresh_btn = GlassButton("Refresh", variant="secondary", icon_name="refresh")
        refresh_btn.clicked.connect(lambda: self.reload_incidents(select_latest=False))
        layout.addWidget(refresh_btn)

        self._root_layout.addWidget(strip)

    def _build_metric_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(10)
        defs = (
            ("total_inc", "Total Incidents", "0", "SQLite incidents table"),
            ("open_inc", "Open Cases", "0", "New / Investigating / Contained"),
            ("critical_inc", "Critical Severity", "0", "Priority triage cases"),
            ("confirmed_inc", "Confirmed", "0", "Analyst-verified incidents"),
            ("evidence_cnt", "Case Evidence", "0", "Centralized SHA-256 records"),
            ("reports_cnt", "Exported Reports", "0", "Completed PDF / JSON artifacts"),
        )
        for idx, (key, label, val, detail) in enumerate(defs):
            card = GlassCard(label, val, detail, state="standby", is_demo=False)
            self._metric_cards[key] = card
            grid.addWidget(card, idx // 3, idx % 3)
        for c in range(3):
            grid.setColumnStretch(c, 1)
        self._root_layout.addLayout(grid)

    def _build_workspace_splitter(self) -> None:
        splitter = QSplitter(Qt.Orientation.Vertical)
        self._root_layout.addWidget(splitter, 1)

        # Top: Searchable / filterable incident queue
        queue_panel = GlassPanel(
            "Incident Queue & Filter Controls",
            badge_text="CASE REGISTRY",
            badge_variant="info",
        )
        flt_row = QHBoxLayout()
        flt_row.setSpacing(8)
        self._search_edit = GlassSearchBar("Search by UID, title, category, or analyst...")
        self._search_edit.textChanged.connect(lambda: self.reload_incidents(select_latest=False))

        self._sev_filter = QComboBox()
        for sev in ("ALL", "Critical", "High", "Medium", "Low", "Informational"):
            self._sev_filter.addItem(f"Severity: {sev}", sev)
        self._sev_filter.currentIndexChanged.connect(
            lambda: self.reload_incidents(select_latest=False)
        )

        self._status_filter = QComboBox()
        for st in ("ALL", "New", "Investigating", "Contained", "Resolved", "Closed"):
            self._status_filter.addItem(f"Status: {st}", st)
        self._status_filter.currentIndexChanged.connect(
            lambda: self.reload_incidents(select_latest=False)
        )

        self._confirm_filter = QComboBox()
        for label, val in (
            ("Verification: ALL", "ALL"),
            ("Suspected", "Suspected"),
            ("Confirmed", "Confirmed"),
        ):
            self._confirm_filter.addItem(label, val)
        self._confirm_filter.currentIndexChanged.connect(
            lambda: self.reload_incidents(select_latest=False)
        )

        flt_row.addWidget(self._search_edit, 2)
        flt_row.addWidget(self._sev_filter, 1)
        flt_row.addWidget(self._status_filter, 1)
        flt_row.addWidget(self._confirm_filter, 1)
        queue_panel.body_layout.addLayout(flt_row)

        flt_row2 = QHBoxLayout()
        flt_row2.setSpacing(8)
        self._date_filter_cb = QCheckBox("Updated Date:")
        self._date_filter_cb.stateChanged.connect(
            lambda: self.reload_incidents(select_latest=False)
        )
        self._date_from = QDateEdit(QDate.currentDate().addDays(-30))
        self._date_from.setCalendarPopup(True)
        self._date_from.dateChanged.connect(lambda: self.reload_incidents(select_latest=False))
        self._date_to = QDateEdit(QDate.currentDate())
        self._date_to.setCalendarPopup(True)
        self._date_to.dateChanged.connect(lambda: self.reload_incidents(select_latest=False))

        clear_btn = GlassButton("Clear Filters", variant="secondary")
        clear_btn.clicked.connect(self._clear_filters)

        flt_row2.addWidget(self._date_filter_cb)
        flt_row2.addWidget(self._date_from)
        flt_row2.addWidget(self._date_to)
        flt_row2.addWidget(clear_btn)
        flt_row2.addStretch(1)
        queue_panel.body_layout.addLayout(flt_row2)

        self._incident_table = GlassTable(
            0,
            8,
            headers=[
                "ID",
                "UID",
                "Title",
                "Severity",
                "Verification",
                "Status",
                "Analyst",
                "Updated UTC",
            ],
        )
        self._incident_table.setSortingEnabled(True)
        self._incident_table.setMinimumHeight(140)
        hdr = self._incident_table.horizontalHeader()
        for col in (0, 1, 3, 4, 5, 6, 7):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._incident_table.itemSelectionChanged.connect(self._on_incident_selected)
        queue_panel.body_layout.addWidget(self._incident_table, 1)
        splitter.addWidget(queue_panel)

        # Bottom: Detail workbench tabs
        self._detail_tabs = QTabWidget()
        apply_glass_tabs(self._detail_tabs)
        self._detail_tabs.addTab(self._build_overview_tab(), "Overview · Lifecycle")
        self._detail_tabs.addTab(self._build_evidence_tab(), "Centralized Evidence")
        self._detail_tabs.addTab(self._build_timeline_tab(), "Investigation Timeline")
        self._detail_tabs.addTab(self._build_notes_tab(), "Analyst Notes · Conclusions")
        self._detail_tabs.addTab(self._build_reports_tab(), "Reports · Export History")
        self._detail_tabs.addTab(self._build_recommendations_tab(), "Defensive Actions")
        self._detail_tabs.addTab(self._build_relationships_tab(), "Relationships · Graph")
        splitter.addWidget(self._detail_tabs)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)

    def _build_overview_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(8)

        self._empty_notice = EmptyStateWidget(
            "No Incident Case Selected",
            (
                "Create a manual incident above or convert a completed investigation in "
                "Investigation Lab to inspect evidence and export PDF/JSON reports."
            ),
            badge_text="READY",
            badge_variant="info",
        )
        layout.addWidget(self._empty_notice)

        ctrl_row1 = QHBoxLayout()
        ctrl_row1.setSpacing(8)
        ctrl_row2 = QHBoxLayout()
        ctrl_row2.setSpacing(8)

        self._edit_sev = QComboBox()
        for sev in ("Critical", "High", "Medium", "Low", "Informational"):
            self._edit_sev.addItem(sev, sev)

        self._edit_status = QComboBox()
        for st in ("New", "Investigating", "Contained", "Resolved", "Closed"):
            self._edit_status.addItem(st, st)

        self._edit_confirm = QComboBox()
        self._edit_confirm.addItem("Suspected (Unverified)", "Suspected")
        self._edit_confirm.addItem("Confirmed (Analyst Attested)", "Confirmed")

        self._edit_analyst = GlassInput("Assigned analyst...")
        self._edit_reason = GlassInput("Transition reason for audit log...")

        self._save_lifecycle_btn = GlassButton(
            "Save Lifecycle Update", variant="primary", icon_name="check"
        )
        self._save_lifecycle_btn.clicked.connect(self._on_save_lifecycle_clicked)
        self._lifecycle_badge = GlassBadge("IDLE", "standby")

        ctrl_row1.addWidget(QLabel("Severity:"))
        ctrl_row1.addWidget(self._edit_sev)
        ctrl_row1.addWidget(QLabel("Status:"))
        ctrl_row1.addWidget(self._edit_status)
        ctrl_row1.addWidget(QLabel("State:"))
        ctrl_row1.addWidget(self._edit_confirm)
        ctrl_row1.addStretch(1)
        ctrl_row1.addWidget(self._save_lifecycle_btn)
        ctrl_row1.addWidget(self._lifecycle_badge)

        ctrl_row2.addWidget(QLabel("Analyst:"))
        ctrl_row2.addWidget(self._edit_analyst, 1)
        ctrl_row2.addWidget(QLabel("Reason:"))
        ctrl_row2.addWidget(self._edit_reason, 2)

        layout.addLayout(ctrl_row1)
        layout.addLayout(ctrl_row2)

        case_bar = QHBoxLayout()
        case_bar.setSpacing(8)
        self._risk_badge = GlassBadge("RISK: N/A", "standby")
        case_bar.addWidget(self._risk_badge)
        self._case_action_lbl = QLabel("Checklist & Milestones ready.")
        self._case_action_lbl.setObjectName("MonoText")
        case_bar.addWidget(self._case_action_lbl, 1)
        self._seed_checklist_btn = GlassButton("Init Checklist", variant="secondary")
        self._seed_checklist_btn.clicked.connect(self._on_seed_checklist_clicked)
        case_bar.addWidget(self._seed_checklist_btn)
        self._add_milestone_btn = GlassButton("Add Handoff Milestone", variant="secondary")
        self._add_milestone_btn.clicked.connect(self._on_add_milestone_clicked)
        case_bar.addWidget(self._add_milestone_btn)
        layout.addLayout(case_bar)

        self._overview_summary = QPlainTextEdit()
        self._overview_summary.setReadOnly(True)
        self._overview_summary.setMaximumHeight(110)
        layout.addWidget(self._overview_summary)

        layout.addWidget(QLabel("Immutable Incident Audit History:"))
        self._history_table = GlassTable(
            0, 6, headers=["Timestamp UTC", "Event", "Actor", "Previous", "New", "Detail"]
        )
        hdr = self._history_table.horizontalHeader()
        for col in (0, 1, 2, 3, 4):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self._history_table, 1)
        return page

    def _build_evidence_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(6)

        top_row = QHBoxLayout()
        top_row.setSpacing(8)
        top_row.addWidget(QLabel("Epistemic Tier:"))
        self._ev_tier_filter = QComboBox()
        self._ev_tier_filter.addItem("All Epistemic Tiers", "ALL")
        for key, label in EPISTEMIC_TIER_LABELS.items():
            self._ev_tier_filter.addItem(label, key)
        self._ev_tier_filter.currentIndexChanged.connect(self._render_evidence_table)

        self._link_inv_combo = QComboBox()
        self._link_inv_btn = GlassButton("Link Investigation", variant="secondary")
        self._link_inv_btn.clicked.connect(self._on_link_investigation_clicked)

        top_row.addWidget(self._ev_tier_filter, 2)
        top_row.addWidget(QLabel("Link Investigation:"))
        top_row.addWidget(self._link_inv_combo, 1)
        top_row.addWidget(self._link_inv_btn)
        self._verify_ev_btn = GlassButton("Verify Evidence", variant="secondary")
        self._verify_ev_btn.clicked.connect(lambda: self._on_review_evidence_clicked("verified"))
        self._dispute_ev_btn = GlassButton("Dispute", variant="secondary")
        self._dispute_ev_btn.clicked.connect(lambda: self._on_review_evidence_clicked("disputed"))
        top_row.addWidget(self._verify_ev_btn)
        top_row.addWidget(self._dispute_ev_btn)
        layout.addLayout(top_row)

        self._evidence_table = GlassTable(
            0,
            7,
            headers=[
                "UID",
                "Type",
                "Epistemic Tier",
                "Source",
                "Origin Ref",
                "Analyst?",
                "SHA-256",
            ],
        )
        hdr = self._evidence_table.horizontalHeader()
        for col in (0, 1, 2, 3, 5, 6):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._evidence_table.itemSelectionChanged.connect(self._on_evidence_row_selected)

        self._evidence_detail = QPlainTextEdit()
        self._evidence_detail.setReadOnly(True)
        self._evidence_detail.setMaximumHeight(115)

        layout.addWidget(self._evidence_table, 2)
        layout.addWidget(self._evidence_detail, 1)
        return page

    def _build_timeline_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        self._timeline_table = GlassTable(
            0, 4, headers=["Timestamp", "Source / Agent", "Origin Reference", "Summary"]
        )
        hdr = self._timeline_table.horizontalHeader()
        for col in (0, 1, 2):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self._timeline_table, 1)
        return page

    def _build_notes_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(6)

        form_row = QHBoxLayout()
        form_row.setSpacing(8)
        self._note_type_combo = QComboBox()
        self._note_type_combo.addItem("Analyst Note", "analyst_note")
        self._note_type_combo.addItem("Analyst Conclusion", "conclusion")
        self._note_type_combo.addItem("Triage Action Log", "action_log")

        self._note_author_edit = GlassInput(text="Local Analyst")
        self._note_content_edit = GlassInput(
            "Document investigation findings, verification steps, or conclusions..."
        )
        self._add_note_btn = GlassButton("Add Note", variant="primary", icon_name="plus")
        self._add_note_btn.clicked.connect(self._on_add_note_clicked)

        form_row.addWidget(self._note_type_combo)
        form_row.addWidget(self._note_author_edit)
        form_row.addWidget(self._note_content_edit, 2)
        form_row.addWidget(self._add_note_btn)
        layout.addLayout(form_row)

        self._notes_table = GlassTable(
            0, 5, headers=["Created UTC", "UID", "Type", "Author", "Content"]
        )
        hdr = self._notes_table.horizontalHeader()
        for col in (0, 1, 2, 3):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self._notes_table, 1)
        return page

    def _build_reports_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(8)

        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)
        self._export_name_edit = GlassInput(
            "Optional filename stem (no slashes/traversal; saved in data/reports/)..."
        )
        self._force_regen_cb = GlassToggle("Force Regenerate")
        ctrl_row.addWidget(self._export_name_edit, 1)
        ctrl_row.addWidget(self._force_regen_cb)
        layout.addLayout(ctrl_row)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self._export_pdf_btn = GlassButton(
            "Export PDF Report", variant="primary", icon_name="export"
        )
        self._export_pdf_btn.clicked.connect(lambda: self._start_export("PDF"))
        self._export_json_btn = GlassButton(
            "Export JSON Report", variant="secondary", icon_name="export"
        )
        self._export_json_btn.clicked.connect(lambda: self._start_export("JSON"))
        self._export_pkg_btn = GlassButton(
            "Export Case Package", variant="secondary", icon_name="export"
        )
        self._export_pkg_btn.clicked.connect(self._on_export_case_package_clicked)
        self._cancel_export_btn = GlassButton("Cancel", variant="danger", icon_name="cancel")
        self._cancel_export_btn.setEnabled(False)
        self._cancel_export_btn.clicked.connect(self._on_cancel_export_clicked)
        btn_row.addWidget(self._export_pdf_btn)
        btn_row.addWidget(self._export_json_btn)
        btn_row.addWidget(self._export_pkg_btn)
        btn_row.addWidget(self._cancel_export_btn)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)

        prog_row = QHBoxLayout()
        self._export_progress = QProgressBar()
        self._export_progress.setRange(0, 100)
        self._export_progress.setValue(0)
        self._export_status_lbl = QLabel("Ready — select an incident and export PDF or JSON.")
        self._export_status_lbl.setObjectName("MutedText")
        prog_row.addWidget(self._export_progress, 1)
        prog_row.addWidget(self._export_status_lbl, 2)
        layout.addLayout(prog_row)

        self._reports_table = GlassTable(
            0, 7, headers=["ID", "Report UID", "Format", "Status", "File Name", "Size", "SHA-256"]
        )
        hdr = self._reports_table.horizontalHeader()
        for col in (0, 1, 2, 3, 5, 6):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self._reports_table, 1)
        return page

    def _build_recommendations_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(6)

        policy_banner = QLabel(
            "All defensive recommendations remain strictly ADVISORY ONLY and require explicit "
            "human analyst authorization before action."
        )
        policy_banner.setObjectName("MutedText")
        layout.addWidget(policy_banner)

        self._case_recs_view = QPlainTextEdit()
        self._case_recs_view.setReadOnly(True)
        self._case_recs_view.setPlainText("No defensive recommendations linked to this case.")
        layout.addWidget(self._case_recs_view, 1)
        return page

    def _build_relationships_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(6)
        self._inc_rel_graph = RelationshipGraphWidget()
        layout.addWidget(self._inc_rel_graph, 1)
        return page

    def _clear_filters(self) -> None:
        self._search_edit.clear()
        self._sev_filter.setCurrentIndex(0)
        self._status_filter.setCurrentIndex(0)
        self._confirm_filter.setCurrentIndex(0)
        self._date_filter_cb.setChecked(False)
        self.reload_incidents(select_latest=False)

    # ------------------------------------------------------------------
    # Actions & Data Refresh
    # ------------------------------------------------------------------

    def _on_new_manual_clicked(self) -> None:
        dlg = _ManualIncidentDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            req = IncidentCreateRequest(
                title=dlg.title_edit.text(),
                description=dlg.desc_edit.toPlainText(),
                category=dlg.category_edit.text(),
                severity=dlg.severity_combo.currentData(),
                confirmation_state=dlg.confirm_combo.currentData(),
                assigned_analyst=dlg.analyst_edit.text(),
            )
            rec = self._incidents.create_manual_incident(req)
        except Exception as exc:
            self._lifecycle_badge.set_state("INVALID", "error")
            self._overview_summary.setPlainText(f"Failed to create incident: {exc}")
            return
        self.reload_incidents(focus_incident_id=rec.id)
        self.incidents_updated.emit()

    def reload_incidents(
        self,
        *,
        focus_incident_id: int | None = None,
        select_latest: bool = False,
    ) -> None:
        all_inc = self._incidents.list_incidents(limit=200)
        all_reports = self._incidents.list_reports(limit=200)
        open_count = sum(1 for r in all_inc if r.status != "Closed")
        critical_count = sum(1 for r in all_inc if r.severity == "Critical")
        conf_count = sum(1 for r in all_inc if r.confirmation_state == "Confirmed")
        completed_reps = sum(1 for r in all_reports if r.status == "completed")

        self._metric_cards["total_inc"].update_data(
            str(len(all_inc)),
            "Tracked cases",
            state="active" if all_inc else "standby",
            is_demo=False,
        )
        self._metric_cards["open_inc"].update_data(
            str(open_count),
            "Active triage queue",
            state="active" if open_count else "standby",
            is_demo=False,
        )
        self._metric_cards["critical_inc"].update_data(
            str(critical_count),
            "Priority escalation",
            state="active" if critical_count else "standby",
            is_demo=False,
        )
        self._metric_cards["confirmed_inc"].update_data(
            str(conf_count),
            "Analyst attested",
            state="active" if conf_count else "standby",
            is_demo=False,
        )
        self._metric_cards["reports_cnt"].update_data(
            str(completed_reps),
            "SHA-256 verified exports",
            state="active" if completed_reps else "standby",
            is_demo=False,
        )

        # Populate investigation linking dropdown
        self._link_inv_combo.clear()
        for inv in self._orchestration.list_investigations(limit=50):
            self._link_inv_combo.addItem(
                f"#{inv.id} · {inv.investigation_uid} ({inv.status})", inv.id
            )

        needle = self._search_edit.text().strip().lower()
        sev_flt = self._sev_filter.currentData()
        st_flt = self._status_filter.currentData()
        conf_flt = self._confirm_filter.currentData()
        use_date = self._date_filter_cb.isChecked()
        d_from = (
            datetime.combine(self._date_from.date().toPython(), time.min, tzinfo=UTC)
            if use_date
            else None
        )
        d_to = (
            datetime.combine(self._date_to.date().toPython(), time.max, tzinfo=UTC)
            if use_date
            else None
        )

        filtered = []
        for inc in all_inc:
            if sev_flt != "ALL" and inc.severity != sev_flt:
                continue
            if st_flt != "ALL" and inc.status != st_flt:
                continue
            if conf_flt != "ALL" and inc.confirmation_state != conf_flt:
                continue
            if use_date and inc.updated_at is not None:
                upd = (
                    inc.updated_at if inc.updated_at.tzinfo else inc.updated_at.replace(tzinfo=UTC)
                )
                if d_from and upd < d_from:
                    continue
                if d_to and upd > d_to:
                    continue
            if needle and not (
                needle in inc.incident_uid.lower()
                or needle in inc.title.lower()
                or needle in inc.category.lower()
                or needle in inc.assigned_analyst.lower()
            ):
                continue
            filtered.append(inc)

        self._incident_table.setSortingEnabled(False)
        self._incident_table.setRowCount(len(filtered))
        desired_id = (
            focus_incident_id if focus_incident_id is not None else self._current_incident_id
        )
        for idx, inc in enumerate(filtered):
            ts = inc.updated_at.strftime("%Y-%m-%d %H:%M:%S") if inc.updated_at else "—"
            vals = (
                str(inc.id),
                inc.incident_uid,
                inc.title,
                inc.severity,
                inc.confirmation_state,
                inc.status,
                inc.assigned_analyst,
                ts,
            )
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, inc.id)
                self._incident_table.setItem(idx, col, cell)
        self._incident_table.setSortingEnabled(True)

        target_row = -1
        if desired_id is not None:
            for r_idx in range(self._incident_table.rowCount()):
                item = self._incident_table.item(r_idx, 0)
                if item and item.data(Qt.ItemDataRole.UserRole) == desired_id:
                    target_row = r_idx
                    break

        if target_row >= 0:
            self._incident_table.selectRow(target_row)
            self._load_incident_detail(int(desired_id))  # type: ignore[arg-type]
        elif select_latest and filtered:
            self._incident_table.selectRow(0)
            first_item = self._incident_table.item(0, 0)
            first_id = first_item.data(Qt.ItemDataRole.UserRole) if first_item else filtered[0].id
            self._load_incident_detail(int(first_id))
        elif not filtered:
            self._clear_detail()

    def _on_incident_selected(self) -> None:
        rows = self._incident_table.selectionModel().selectedRows()
        if not rows:
            return
        cell = self._incident_table.item(rows[0].row(), 0)
        inc_id = cell.data(Qt.ItemDataRole.UserRole) if cell else None
        if inc_id is not None:
            self._load_incident_detail(int(inc_id))

    def _clear_detail(self) -> None:
        self._current_incident_id = None
        self._current_bundle = None
        self._empty_notice.setVisible(True)
        self._overview_summary.clear()
        self._history_table.setRowCount(0)
        self._evidence_table.setRowCount(0)
        self._evidence_detail.setPlainText("No evidence selected.")
        self._timeline_table.setRowCount(0)
        self._notes_table.setRowCount(0)
        self._reports_table.setRowCount(0)
        self._case_recs_view.setPlainText("No incident selected.")
        self._metric_cards["evidence_cnt"].update_data(
            "0", "No case selected", state="standby", is_demo=False
        )

    def _load_incident_detail(self, incident_id: int) -> None:
        try:
            bundle = self._incidents.get_incident_bundle(incident_id)
        except Exception as exc:
            self._clear_detail()
            self._overview_summary.setPlainText(str(exc))
            return

        self._current_incident_id = incident_id
        self._current_bundle = bundle
        self._empty_notice.setVisible(False)
        inc = bundle["incident"]
        invs = bundle["investigations"]
        ev_items = bundle["evidence_items"]
        notes = bundle["notes"]
        history = bundle["history"]
        reports = bundle["reports"]

        self._edit_sev.setCurrentText(inc.severity)
        self._edit_status.setCurrentText(inc.status)
        idx_c = self._edit_confirm.findData(inc.confirmation_state)
        if idx_c >= 0:
            self._edit_confirm.setCurrentIndex(idx_c)
        self._edit_analyst.setText(inc.assigned_analyst)
        self._lifecycle_badge.set_state(
            f"{inc.status.upper()} · {inc.confirmation_state.upper()}",
            "live" if inc.confirmation_state == "Confirmed" else "info",
        )

        self._metric_cards["evidence_cnt"].update_data(
            str(len(ev_items)),
            f"{len(invs)} linked investigation(s)",
            state="active" if ev_items else "standby",
            is_demo=False,
        )

        inv_uids = ", ".join(i.investigation_uid for i in invs) or "None (Manual Case)"
        checklist = self._incidents.list_checklist_items(
            target_type="incident", target_id=incident_id
        )
        milestones = self._incidents.list_milestones(target_type="incident", target_id=incident_id)
        done_chk = sum(1 for c in checklist if c.status == "completed")
        self._case_action_lbl.setText(
            f"Checklist: {done_chk}/{len(checklist)} done · Milestones: {len(milestones)}"
        )
        risk_line = ""
        if self._risk is not None:
            try:
                risk_res = self._risk.assess_incident(incident_id, persist=False)
                self._risk_badge.set_state(
                    f"RISK {risk_res.risk_score:.1f}/100",
                    "error"
                    if risk_res.risk_score >= 70
                    else ("info" if risk_res.risk_score >= 40 else "standby"),
                )
                risk_line = (
                    f"\nExplainable Risk: {risk_res.risk_score:.1f}/100 | "
                    f"ML Conf: {risk_res.ml_confidence:.2f} | "
                    f"Corr Conf: {risk_res.correlation_confidence:.2f} "
                    f"(separate from Severity={inc.severity} & State={inc.confirmation_state})"
                )
            except Exception:
                self._risk_badge.set_state("RISK: N/A", "standby")

        self._overview_summary.setPlainText(
            f"UID: {inc.incident_uid} | Title: {inc.title} | Category: {inc.category}\n"
            f"Linked Investigations: {inv_uids}\n"
            f"Description: {inc.description or 'No description recorded.'}" + risk_line
        )

        # History table
        self._history_table.setRowCount(len(history))
        for row_idx, h in enumerate(history):
            ts = h.created_at.strftime("%Y-%m-%d %H:%M:%S") if h.created_at else "—"
            for col, val in enumerate(
                (ts, h.event_type, h.actor, h.previous_value or "—", h.new_value or "—", h.detail)
            ):
                self._history_table.setItem(row_idx, col, QTableWidgetItem(val))

        self._render_evidence_table()

        # Timeline table (combine timeline_event items or investigation timelines)
        tl_items = [e for e in ev_items if e.evidence_type == "timeline_event"]
        self._timeline_table.setRowCount(len(tl_items))
        for row_idx, ev in enumerate(tl_items):
            for col, val in enumerate(
                (
                    ev.timestamp_utc or "—",
                    ev.source_agent_or_subsystem,
                    ev.original_source_ref,
                    ev.description,
                )
            ):
                self._timeline_table.setItem(row_idx, col, QTableWidgetItem(val))

        # Notes table
        self._notes_table.setRowCount(len(notes))
        for row_idx, n in enumerate(notes):
            ts = n.created_at.strftime("%Y-%m-%d %H:%M:%S") if n.created_at else "—"
            for col, val in enumerate((ts, n.note_uid, n.note_type, n.author, n.content)):
                self._notes_table.setItem(row_idx, col, QTableWidgetItem(val))

        # Reports table
        self._reports_table.setRowCount(len(reports))
        for row_idx, rep in enumerate(reports):
            for col, val in enumerate(
                (
                    str(rep.id),
                    rep.report_uid,
                    rep.report_format,
                    rep.status.upper(),
                    rep.file_name or "—",
                    f"{rep.file_size_bytes:,} B",
                    (rep.sha256_hash[:18] + "...") if rep.sha256_hash else "—",
                )
            ):
                self._reports_table.setItem(row_idx, col, QTableWidgetItem(val))

        # Defensive recommendations & analyst conclusions summary
        rec_items = [e for e in ev_items if e.epistemic_tier == "defensive_recommendations"]
        conclusions = [n for n in notes if n.note_type == "conclusion"]
        rec_lines: list[str] = [f"Analyst Conclusions ({len(conclusions)}):"]
        for c in conclusions:
            rec_lines.append(f"  • [{c.author}] {c.content}")
        if not conclusions:
            rec_lines.append("  • No formal analyst conclusions recorded yet.")
        rec_lines.extend(["", f"Recommended Defensive Actions ({len(rec_items)}):"])
        for r_item in rec_items:
            rec_lines.append(
                f"  • [{r_item.source_agent_or_subsystem}] ({r_item.original_source_ref}) "
                f"{r_item.description}"
            )
        if not rec_items:
            rec_lines.append("  • No advisory defensive recommendations attached.")
        self._case_recs_view.setPlainText("\n".join(rec_lines))

        # Phase 9.5 Incident Relationship Visualization
        g_nodes: list[dict[str, Any]] = [
            {
                "id": inc.incident_uid,
                "label": f"{inc.incident_uid} ({inc.confirmation_state})",
                "kind": "incident",
                "center": True,
            }
        ]
        g_edges: list[tuple[str, str, str]] = []
        for inv in invs[:6]:
            g_nodes.append(
                {
                    "id": inv.investigation_uid,
                    "label": inv.investigation_uid,
                    "kind": "investigation",
                }
            )
            g_edges.append((inc.incident_uid, inv.investigation_uid, "linked_case"))
        for ev in ev_items[:8]:
            ref = f"ev:{ev.original_source_ref}"[:28]
            if not any(n["id"] == ref for n in g_nodes):
                kind = (
                    "ioc"
                    if "threat_intel" in ev.evidence_type
                    else ("flow" if "flow" in ev.evidence_type else "entity")
                )
                g_nodes.append({"id": ref, "label": ref, "kind": kind})
                g_edges.append((inc.incident_uid, ref, ev.evidence_type[:12]))
        self._inc_rel_graph.set_graph(g_nodes, g_edges)

    def _render_evidence_table(self) -> None:
        if not self._current_bundle:
            self._evidence_table.setRowCount(0)
            return
        tier = self._ev_tier_filter.currentData()
        items = [
            ev
            for ev in self._current_bundle["evidence_items"]
            if tier == "ALL" or ev.epistemic_tier == tier
        ]
        self._evidence_table.setRowCount(len(items))
        for row_idx, ev in enumerate(items):
            vals = (
                ev.evidence_uid,
                ev.evidence_type,
                ev.epistemic_tier,
                ev.source_agent_or_subsystem,
                ev.original_source_ref,
                "Yes" if ev.is_analyst_generated else "No",
                ev.sha256_hash[:18] + "...",
            )
            for col, val in enumerate(vals):
                cell = QTableWidgetItem(val)
                cell.setData(Qt.ItemDataRole.UserRole, ev)
                self._evidence_table.setItem(row_idx, col, cell)
        if items:
            self._evidence_table.selectRow(0)
        else:
            self._evidence_detail.setPlainText("0 evidence items in selected tier.")

    def _on_evidence_row_selected(self) -> None:
        sel = self._evidence_table.selectionModel().selectedRows()
        if not sel:
            return
        cell = self._evidence_table.item(sel[0].row(), 0)
        ev = cell.data(Qt.ItemDataRole.UserRole) if cell else None
        if ev is not None:
            try:
                parsed = json.loads(ev.payload_json)
            except json.JSONDecodeError:
                parsed = ev.payload_json
            self._evidence_detail.setPlainText(
                f"Evidence UID: {ev.evidence_uid} | Type: {ev.evidence_type} | "
                f"SHA-256: {ev.sha256_hash}\n"
                f"Origin: {ev.source_agent_or_subsystem} ({ev.original_source_ref}) | "
                f"Analyst Generated: {ev.is_analyst_generated}\n\n"
                + json.dumps(parsed, indent=2, default=str)
            )

    def _on_save_lifecycle_clicked(self) -> None:
        if self._current_incident_id is None:
            return
        try:
            req = IncidentUpdateRequest(
                severity=self._edit_sev.currentData(),
                status=self._edit_status.currentData(),
                confirmation_state=self._edit_confirm.currentData(),
                assigned_analyst=self._edit_analyst.text(),
                reason=self._edit_reason.text(),
            )
            self._incidents.update_incident(
                self._current_incident_id, req, actor=self._edit_analyst.text() or "Local Analyst"
            )
            self._edit_reason.clear()
        except Exception as exc:
            self._lifecycle_badge.set_state("INVALID UPDATE", "error")
            self._overview_summary.setPlainText(f"Update failed: {exc}")
            return
        self.reload_incidents(focus_incident_id=self._current_incident_id)
        self.incidents_updated.emit()

    def _on_seed_checklist_clicked(self) -> None:
        if self._current_incident_id is None:
            return
        items = self._incidents.ensure_default_checklist(
            target_type="incident", target_id=self._current_incident_id
        )
        self._case_action_lbl.setText(f"Checklist initialized ({len(items)} steps).")
        self._load_incident_detail(self._current_incident_id)

    def _on_add_milestone_clicked(self) -> None:
        if self._current_incident_id is None:
            return
        self._incidents.add_milestone(
            target_type="incident",
            target_id=self._current_incident_id,
            milestone_type="handoff",
            title="Analyst Handoff Checkpoint",
            detail="Recorded shift handoff summary for next reviewer.",
        )
        self._load_incident_detail(self._current_incident_id)

    def _on_review_evidence_clicked(self, status: str) -> None:
        sel = self._evidence_table.selectionModel().selectedRows()
        if not sel or self._current_incident_id is None:
            return
        cell = self._evidence_table.item(sel[0].row(), 0)
        ev = cell.data(Qt.ItemDataRole.UserRole) if cell else None
        if ev is not None:
            self._incidents.set_evidence_review_status(ev.id, review_status=status)
            self._load_incident_detail(self._current_incident_id)

    def _on_export_case_package_clicked(self) -> None:
        if self._current_incident_id is None or self._reports_dir is None:
            return
        try:
            out = self._incidents.export_investigation_package(
                incident_id=self._current_incident_id,
                reports_dir=self._reports_dir,
            )
            self._export_status_lbl.setText(
                f"Case package saved: {Path(out['file_path']).name} "
                f"(SHA-256: {out['manifest_sha256'][:12]}...)"
            )
        except Exception as exc:
            self._export_status_lbl.setText(f"Case package error: {exc}")

    def _on_link_investigation_clicked(self) -> None:
        if self._current_incident_id is None:
            return
        inv_id = self._link_inv_combo.currentData()
        if inv_id is None:
            return
        try:
            self._incidents.link_investigation(
                self._current_incident_id,
                int(inv_id),
                actor=self._edit_analyst.text() or "Local Analyst",
            )
        except Exception as exc:
            self._export_status_lbl.setText(f"Link investigation failed: {exc}")
            return
        self.reload_incidents(focus_incident_id=self._current_incident_id)
        self.incidents_updated.emit()

    def _on_seed_checklist_clicked(self) -> None:
        if self._current_incident_id is None:
            return
        items = self._incidents.ensure_default_checklist(
            target_type="incident", target_id=self._current_incident_id
        )
        self._case_action_lbl.setText(f"Checklist initialized ({len(items)} steps).")
        self._load_incident_detail(self._current_incident_id)

    def _on_add_milestone_clicked(self) -> None:
        if self._current_incident_id is None:
            return
        self._incidents.add_milestone(
            target_type="incident",
            target_id=self._current_incident_id,
            milestone_type="handoff",
            title="Analyst Handoff Checkpoint",
            detail="Recorded shift handoff summary for next reviewer.",
        )
        self._load_incident_detail(self._current_incident_id)

    def _on_review_evidence_clicked(self, status: str) -> None:
        sel = self._evidence_table.selectionModel().selectedRows()
        if not sel or self._current_incident_id is None:
            return
        cell = self._evidence_table.item(sel[0].row(), 0)
        ev = cell.data(Qt.ItemDataRole.UserRole) if cell else None
        if ev is not None:
            self._incidents.set_evidence_review_status(ev.id, review_status=status)
            self._load_incident_detail(self._current_incident_id)

    def _on_add_note_clicked(self) -> None:
        if self._current_incident_id is None:
            return
        try:
            req = IncidentNoteRequest(
                note_type=self._note_type_combo.currentData(),
                author=self._note_author_edit.text(),
                content=self._note_content_edit.text(),
            )
            self._incidents.add_note(self._current_incident_id, req)
            self._note_content_edit.clear()
        except Exception as exc:
            self._export_status_lbl.setText(f"Note error: {exc}")
            return
        self.reload_incidents(focus_incident_id=self._current_incident_id)
        self.incidents_updated.emit()

    def _start_export(self, fmt: str) -> None:
        if self._current_incident_id is None or self._active_worker is not None:
            return
        worker = ReportExportWorker(
            self._reports,
            incident_id=self._current_incident_id,
            report_format=fmt,
            custom_filename=self._export_name_edit.text().strip() or None,
            force_regenerate=self._force_regen_cb.isChecked(),
        )
        self._active_worker = worker
        self._export_pdf_btn.setEnabled(False)
        self._export_json_btn.setEnabled(False)
        self._cancel_export_btn.setEnabled(True)
        self._export_progress.setValue(5)
        self._export_status_lbl.setText(f"Exporting {fmt} report...")

        worker.progress_changed.connect(self._on_export_progress)
        worker.completed.connect(self._on_export_completed)
        worker.cancelled.connect(self._on_export_cancelled)
        worker.failed.connect(self._on_export_failed)
        worker.finished.connect(self._on_export_finished)
        self._workers.start_worker(worker)

    def _on_cancel_export_clicked(self) -> None:
        if self._active_worker is not None:
            self._export_status_lbl.setText("Cancelling report export...")
            self._active_worker.request_cancel()

    def _on_export_progress(self, pct: int, msg: str) -> None:
        self._export_progress.setValue(pct)
        self._export_status_lbl.setText(msg)

    def _on_export_completed(self, summary: dict) -> None:
        self._export_progress.setValue(100)
        reused = " (reused verified artifact)" if summary.get("duplicate_reused") else ""
        sha_short = str(summary.get("sha256_hash", ""))[:16]
        self._export_status_lbl.setText(
            f"Exported {summary.get('file_name')} · SHA-256 {sha_short}...{reused}"
        )
        self.reload_incidents(focus_incident_id=self._current_incident_id)
        self.incidents_updated.emit()

    def _on_export_cancelled(self, msg: str) -> None:
        self._export_progress.setValue(0)
        self._export_status_lbl.setText(f"Cancelled: {msg}")
        self.reload_incidents(focus_incident_id=self._current_incident_id)

    def _on_export_failed(self, err: str) -> None:
        self._export_progress.setValue(0)
        self._export_status_lbl.setText(f"Export failed: {err}")
        self.reload_incidents(focus_incident_id=self._current_incident_id)

    def _on_export_finished(self) -> None:
        self._active_worker = None
        self._export_pdf_btn.setEnabled(True)
        self._export_json_btn.setEnabled(True)
        self._cancel_export_btn.setEnabled(False)

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        del snapshot
        self.reload_incidents(select_latest=False)
