"""Threat Detection console backed by validated ML FlowPrediction & NetworkFlow records."""

from __future__ import annotations

import json
from datetime import UTC, datetime, time
from typing import Any

import numpy as np
import pyqtgraph as pg
from PySide6.QtCore import QDate, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.config.logging_config import get_logger
from app.core.exceptions import ModelCompatibilityError
from app.incidents.schemas import IncidentCreateRequest, ManualEvidenceRequest
from app.services.incident_service import IncidentService
from app.services.ml_service import MLService
from app.services.rules_service import DetectionRulesService
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.chart_theme import style_plot_widget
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
from app.ui.components.section_panel import GlassPanel
from app.ui.components.status_badge import GlassBadge
from app.ui.pages.base_page import BasePage
from app.ui.themes.dark_theme import COLORS
from app.workers.ingestion_workers import WorkerCoordinator
from app.workers.ml_workers import MLInferenceWorker

logger = get_logger("ui.threat_detection")

_PAGE_LIMIT = 200


def _safe_json(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


class _FlowMetadataDialog(GlassDialog):
    """Read-only inspector for bidirectional flow metadata and canonical 24 features."""

    def __init__(self, bundle: dict[str, Any], parent=None) -> None:
        flow = bundle.get("flow")
        feat = bundle.get("flow_feature")
        pred = bundle.get("prediction")
        title = f"Flow Details — #{flow.id}" if flow is not None else "Flow Details"
        subtitle = (
            f"{flow.src_ip}:{flow.src_port or '—'} -> "
            f"{flow.dst_ip}:{flow.dst_port or '—'} · {flow.protocol} · Header statistics only"
            if flow is not None
            else "Header & directional statistics only — raw packet payloads are never persisted."
        )
        super().__init__(title, subtitle=subtitle, icon_name="network", parent=parent)
        self.setMinimumSize(640, 520)

        text_view = QPlainTextEdit()
        text_view.setReadOnly(True)
        lines: list[str] = []
        if flow is not None:
            lines.extend(
                [
                    "=== Bidirectional Network Flow ===",
                    f"flow_id: {flow.id} | uid: {flow.flow_uid}",
                    f"capture_id: {flow.capture_id}",
                    f"endpoints: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}",
                    f"protocol: {flow.protocol} | duration_sec: {flow.duration_sec:.6f}",
                    (
                        f"packets: fwd={flow.forward_packets}, bwd={flow.reverse_packets}, "
                        f"total={flow.total_packets}"
                    ),
                    (
                        f"bytes: fwd={flow.forward_bytes}, bwd={flow.reverse_bytes}, "
                        f"total={flow.total_bytes}"
                    ),
                    f"flags_summary: {flow.tcp_flags_summary}",
                ]
            )
        if pred is not None:
            lines.extend(
                [
                    "",
                    "=== ML Prediction Record ===",
                    f"prediction_uid: {pred.prediction_uid}",
                    f"model: {pred.model_name} {pred.model_version} ({pred.model_type})",
                    f"predicted_class: {pred.predicted_class}",
                    f"probability: {pred.confidence_or_probability}",
                    f"anomaly_score: {pred.anomaly_score}",
                    f"decision_threshold: {pred.decision_threshold}",
                ]
            )
        if feat is not None:
            lines.extend(
                [
                    "",
                    f"=== Canonical Feature Envelope ({feat.schema_version}) ===",
                    f"source_type: {feat.source_type} | source_file: {feat.source_file}",
                    json.dumps(
                        _safe_json(feat.normalized_features_json, {}), indent=2, default=str
                    ),
                ]
            )
        text_view.setPlainText("\n".join(lines))
        self.body_layout.addWidget(text_view, 1)

        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        btns.rejected.connect(self.reject)
        self.body_layout.addWidget(btns)


class _DetectionIncidentDialog(GlassDialog):
    """Create a Suspected incident or link an ML detection to an existing open incident."""

    def __init__(
        self,
        *,
        row: dict[str, Any],
        open_incidents: list[Any],
        parent=None,
    ) -> None:
        super().__init__(
            "Create or Link Incident from Detection",
            subtitle=(
                "Guardrail: Incidents created from ML detections initialize as 'Suspected'. "
                "Human analyst confirmation is always required."
            ),
            icon_name="reports",
            parent=parent,
        )
        self.setMinimumWidth(510)

        form = QFormLayout()
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("Create New Suspected Incident", "create")
        if open_incidents:
            self.mode_combo.addItem("Link Evidence to Existing Incident", "link")

        self.existing_combo = QComboBox()
        for inc in open_incidents:
            self.existing_combo.addItem(
                f"#{inc.id} [{inc.incident_uid}] {inc.title[:52]} ({inc.severity})",
                inc.id,
            )
        self.existing_combo.setEnabled(False)

        self.title_edit = GlassInput(
            text=(
                f"ML Detection ({row['predicted_class']}): "
                f"{row['src_ip']} -> {row['dst_ip']} (Flow #{row['flow_id']})"
            )
        )
        self.severity_combo = QComboBox()
        for sev in ("Critical", "High", "Medium", "Low", "Informational"):
            self.severity_combo.addItem(sev, sev)
        is_attack = str(row["predicted_class"]).upper() not in ("BENIGN", "NORMAL")
        self.severity_combo.setCurrentText("Medium" if is_attack else "Low")

        self.analyst_edit = GlassInput(text="Local Analyst")
        self.note_edit = QPlainTextEdit(
            f"Flow #{row['flow_id']} ({row['protocol']}) scored by "
            f"{row['model_name']} {row['model_version']} ({row['model_type']}) "
            f"as '{row['predicted_class']}'. Prediction UID: {row['prediction_uid']}."
        )
        self.note_edit.setMaximumHeight(95)

        form.addRow("Action:", self.mode_combo)
        form.addRow("Existing Incident:", self.existing_combo)
        form.addRow("New Title:", self.title_edit)
        form.addRow("Severity:", self.severity_combo)
        form.addRow("Analyst:", self.analyst_edit)
        form.addRow("Summary Note:", self.note_edit)
        self.body_layout.addLayout(form)

        def _toggle_mode() -> None:
            is_create = self.mode_combo.currentData() == "create"
            self.existing_combo.setEnabled(not is_create)
            self.title_edit.setEnabled(is_create)
            self.severity_combo.setEnabled(is_create)

        self.mode_combo.currentIndexChanged.connect(_toggle_mode)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.body_layout.addWidget(buttons)


class ThreatDetectionPage(BasePage):
    """Full Threat Detection workbench backed by real FlowPrediction & NetworkFlow data."""

    detections_updated = Signal()
    investigate_detection_requested = Signal(dict)
    incident_created_or_linked = Signal(int)

    def __init__(
        self,
        ml_service: MLService,
        incident_service: IncidentService,
        worker_coordinator: WorkerCoordinator,
        rules_service: DetectionRulesService | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._ml = ml_service
        self._incidents = incident_service
        self._workers = worker_coordinator
        self._rules = rules_service
        self._active_worker: MLInferenceWorker | None = None

        self._rows: list[dict[str, Any]] = []
        self._total_matching: int = 0
        self._offset: int = 0
        self._selected_bundle: dict[str, Any] | None = None
        self._selected_row: dict[str, Any] | None = None
        self._metric_cards: dict[str, GlassCard] = {}
        self._is_populating_combos = False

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
        self._build_analytics_row()
        self._build_explorer_and_details()

        self.reload_all()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_header_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        outer = QVBoxLayout(strip)
        outer.setContentsMargins(14, 10, 14, 10)
        outer.setSpacing(8)

        row1 = QHBoxLayout()
        row1.setSpacing(10)

        self._module_badge = GlassBadge("ACTIVE · THREAT DETECTION", "live")
        row1.addWidget(self._module_badge)

        row1.addWidget(QLabel("Active Model:"))
        self._header_model_combo = QComboBox()
        self._header_model_combo.setMinimumWidth(0)
        self._header_model_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self._header_model_combo.setMinimumContentsLength(10)
        self._header_model_combo.currentIndexChanged.connect(self._on_header_model_changed)
        row1.addWidget(self._header_model_combo, 1)

        self._model_status_badge = GlassBadge("CHECKING", "standby")
        row1.addWidget(self._model_status_badge)
        outer.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self._status_label = QLabel("Validating model registry & flow predictions...")
        self._status_label.setObjectName("MutedText")
        self._status_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        row2.addWidget(self._status_label, 1)

        self._progress_bar = QProgressBar()
        self._progress_bar.setFixedWidth(160)
        self._progress_bar.setVisible(False)
        row2.addWidget(self._progress_bar)

        self._verify_btn = GlassButton("Verify Integrity", variant="secondary", icon_name="check")
        self._verify_btn.clicked.connect(self._verify_selected_model)
        row2.addWidget(self._verify_btn)

        self._score_btn = GlassButton(
            "Score Persisted Flows", variant="primary", icon_name="activity"
        )
        self._score_btn.clicked.connect(self._run_scoring_worker)
        row2.addWidget(self._score_btn)

        self._eval_rules_btn = GlassButton(
            "Evaluate Rules", variant="secondary", icon_name="threat"
        )
        self._eval_rules_btn.setEnabled(self._rules is not None)
        self._eval_rules_btn.clicked.connect(self._run_behavioral_rules)
        row2.addWidget(self._eval_rules_btn)

        self._cancel_btn = GlassButton("Cancel", variant="danger", icon_name="cancel")
        self._cancel_btn.setVisible(False)
        self._cancel_btn.clicked.connect(self._cancel_scoring)
        row2.addWidget(self._cancel_btn)
        outer.addLayout(row2)

        self._root_layout.addWidget(strip)

    def _build_metric_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)
        cards = (
            ("evaluated", "Evaluated Flows", "0", "Filtered / total scored flows", "info"),
            ("suspicious", "Suspicious Flagged", "0", "Non-benign ML classifications", "standby"),
            ("benign", "Benign Flows", "0", "Benign ML classifications", "active"),
            ("model", "Model Validation", "NO MODEL", "SHA-256 & aegis.flow.v1 gate", "planned"),
        )
        for idx, (key, title, val, sub, state) in enumerate(cards):
            card = GlassCard(title, val, sub, state=state, is_demo=False)
            self._metric_cards[key] = card
            grid.addWidget(card, 0, idx)
            grid.setColumnStretch(idx, 1)
        self._root_layout.addLayout(grid)

    def _build_analytics_row(self) -> None:
        row = QHBoxLayout()
        row.setSpacing(12)

        dist_panel = GlassPanel(
            "Detection Class Distribution",
            badge_text="CLASS COUNTS",
            badge_variant="info",
        )
        self._dist_plot = pg.PlotWidget()
        style_plot_widget(
            self._dist_plot,
            title="Predicted Class Counts",
            y_label="Flows",
            x_label="Class Index",
        )
        self._dist_plot.setMinimumWidth(0)
        self._dist_plot.setMinimumHeight(185)
        self._dist_plot.setMaximumHeight(210)
        dist_panel.add_widget(self._dist_plot)
        self._dist_legend = QLabel("No prediction data.")
        self._dist_legend.setObjectName("MonoText")
        self._dist_legend.setWordWrap(True)
        dist_panel.add_widget(self._dist_legend)
        row.addWidget(dist_panel, 1)

        timeline_panel = GlassPanel(
            "Detection Activity Timeline",
            badge_text="TIMELINE",
            badge_variant="live",
        )
        self._timeline_plot = pg.PlotWidget()
        style_plot_widget(
            self._timeline_plot,
            title="Evaluation Activity Over Time",
            y_label="Detections",
            x_label="Time Bucket",
        )
        self._timeline_plot.setMinimumWidth(0)
        self._timeline_plot.setMinimumHeight(185)
        self._timeline_plot.setMaximumHeight(210)
        timeline_panel.add_widget(self._timeline_plot)
        self._timeline_legend = QLabel("Blue = Benign · Coral = Suspicious")
        self._timeline_legend.setObjectName("MonoText")
        timeline_panel.add_widget(self._timeline_legend)
        row.addWidget(timeline_panel, 1)

        self._root_layout.addLayout(row)

    def _build_explorer_and_details(self) -> None:
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(6)

        # Left: Filter bar + Explorer Table + Pagination
        left_panel = GlassPanel(
            "Detection Explorer",
            badge_text="FLOW PREDICTIONS",
            badge_variant="info",
        )

        filter_row1 = QHBoxLayout()
        filter_row1.setSpacing(8)
        self._search_edit = GlassSearchBar("Search Flow ID, Source IP, Dest IP, Class...")
        self._search_edit.textChanged.connect(self._on_filter_changed)
        filter_row1.addWidget(self._search_edit, 2)

        self._class_combo = QComboBox()
        self._class_combo.addItem("All Classes", "ALL")
        self._class_combo.currentIndexChanged.connect(self._on_filter_changed)
        filter_row1.addWidget(self._class_combo, 1)

        self._model_filter_combo = QComboBox()
        self._model_filter_combo.addItem("All Models", None)
        self._model_filter_combo.currentIndexChanged.connect(self._on_filter_changed)
        filter_row1.addWidget(self._model_filter_combo, 1)

        self._proto_combo = QComboBox()
        self._proto_combo.addItem("All Protocols", "ALL")
        self._proto_combo.currentIndexChanged.connect(self._on_filter_changed)
        filter_row1.addWidget(self._proto_combo, 1)
        left_panel.add_layout(filter_row1)

        filter_row2 = QHBoxLayout()
        filter_row2.setSpacing(10)
        self._suspicious_only_cb = GlassToggle("Suspicious Only")
        self._suspicious_only_cb.toggled.connect(lambda _c: self._on_filter_changed())
        filter_row2.addWidget(self._suspicious_only_cb)

        self._date_filter_cb = QCheckBox("Date Range:")
        self._date_filter_cb.stateChanged.connect(self._on_filter_changed)
        filter_row2.addWidget(self._date_filter_cb)

        self._date_from = QDateEdit(QDate.currentDate().addDays(-7))
        self._date_from.setCalendarPopup(True)
        self._date_from.dateChanged.connect(self._on_filter_changed)
        filter_row2.addWidget(self._date_from)

        self._date_to = QDateEdit(QDate.currentDate())
        self._date_to.setCalendarPopup(True)
        self._date_to.dateChanged.connect(self._on_filter_changed)
        filter_row2.addWidget(self._date_to)
        filter_row2.addStretch(1)
        left_panel.add_layout(filter_row2)

        filter_row3 = QHBoxLayout()
        filter_row3.setSpacing(8)
        clear_btn = GlassButton("Clear Filters", variant="secondary")
        clear_btn.clicked.connect(self._clear_filters)
        filter_row3.addWidget(clear_btn)

        export_csv_btn = GlassButton("Export CSV", variant="secondary", icon_name="export")
        export_csv_btn.clicked.connect(lambda: self._export_filtered("csv"))
        filter_row3.addWidget(export_csv_btn)

        export_json_btn = GlassButton("Export JSON", variant="secondary", icon_name="export")
        export_json_btn.clicked.connect(lambda: self._export_filtered("json"))
        filter_row3.addWidget(export_json_btn)
        filter_row3.addStretch(1)
        left_panel.add_layout(filter_row3)

        self._empty_widget = EmptyStateWidget(
            "No ML Detections Found",
            (
                "No persisted FlowPrediction records match your filters. Import traffic in Network "
                "Monitor and click 'Score Persisted Flows' using a validated model."
            ),
            badge_text="EMPTY",
            badge_variant="planned",
        )
        left_panel.add_widget(self._empty_widget)

        self._table = GlassTable(
            0,
            10,
            headers=[
                "Flow ID",
                "Source IP",
                "Destination IP",
                "Src Port",
                "Dst Port",
                "Protocol",
                "Prediction Class",
                "Score / Confidence",
                "Model",
                "Evaluated At",
            ],
        )
        self._table.setSortingEnabled(True)
        self._table.setMinimumWidth(0)
        self._table.setMinimumHeight(300)
        self._table.itemSelectionChanged.connect(self._on_row_selected)
        left_panel.add_widget(self._table)

        page_row = QHBoxLayout()
        self._page_info_lbl = QLabel("Showing 0 of 0 detections")
        self._page_info_lbl.setObjectName("MutedText")
        page_row.addWidget(self._page_info_lbl, 1)
        self._prev_btn = GlassButton("Previous", variant="secondary")
        self._prev_btn.clicked.connect(self._prev_page)
        page_row.addWidget(self._prev_btn)
        self._next_btn = GlassButton("Next", variant="secondary")
        self._next_btn.clicked.connect(self._next_page)
        page_row.addWidget(self._next_btn)
        left_panel.add_layout(page_row)

        # Right: Detailed Inspector + Actions
        right_panel = GlassPanel(
            "Detection Inspector",
            badge_text="PROVENANCE",
            badge_variant="live",
        )

        action_bar = QHBoxLayout()
        action_bar.setSpacing(6)
        self._flow_btn = GlassButton("Flow Details", variant="secondary", icon_name="network")
        self._flow_btn.setEnabled(False)
        self._flow_btn.clicked.connect(self._open_flow_details)
        action_bar.addWidget(self._flow_btn)

        self._investigate_btn = GlassButton(
            "Investigate", variant="primary", icon_name="investigation"
        )
        self._investigate_btn.setEnabled(False)
        self._investigate_btn.clicked.connect(self._launch_investigation_from_detection)
        action_bar.addWidget(self._investigate_btn)

        self._incident_btn = GlassButton("Incident", variant="secondary", icon_name="reports")
        self._incident_btn.setEnabled(False)
        self._incident_btn.clicked.connect(self._create_or_link_incident)
        action_bar.addWidget(self._incident_btn)
        right_panel.add_layout(action_bar)

        self._detail_tabs = QTabWidget()
        apply_glass_tabs(self._detail_tabs)
        self._overview_view = QPlainTextEdit()
        self._overview_view.setReadOnly(True)
        self._overview_view.setPlainText("Select a detection row to inspect scores and metadata.")
        self._detail_tabs.addTab(self._overview_view, "Scores")

        self._features_table = GlassTable(
            0, 3, headers=["Canonical Feature", "Flow Value", "Model Importance"]
        )
        self._features_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self._detail_tabs.addTab(self._features_table, "Drivers")

        self._links_view = QPlainTextEdit()
        self._links_view.setReadOnly(True)
        self._links_view.setPlainText("No detection selected.")
        self._detail_tabs.addTab(self._links_view, "Evidence · Cases")

        # Phase 9.5 Analyst Feedback & Threshold Preview Tab
        fb_tab = QWidget()
        fb_lay = QVBoxLayout(fb_tab)
        fb_lay.setContentsMargins(6, 8, 6, 6)
        fb_lay.setSpacing(8)

        th_row = QHBoxLayout()
        th_row.addWidget(QLabel("Preview Threshold:"))
        self._thresh_spin = QDoubleSpinBox()
        self._thresh_spin.setRange(0.05, 0.95)
        self._thresh_spin.setSingleStep(0.05)
        self._thresh_spin.setValue(0.50)
        self._thresh_spin.valueChanged.connect(self._update_threshold_preview)
        th_row.addWidget(self._thresh_spin)
        self._thresh_preview_lbl = QLabel("Select a detection to preview threshold decision.")
        self._thresh_preview_lbl.setObjectName("MutedText")
        self._thresh_preview_lbl.setWordWrap(True)
        th_row.addWidget(self._thresh_preview_lbl, 1)
        fb_lay.addLayout(th_row)

        verdict_row = QHBoxLayout()
        verdict_row.addWidget(QLabel("Analyst Verdict:"))
        self._feedback_verdict = QComboBox()
        for label, val in (
            ("True Positive (Confirmed Threat)", "true_positive"),
            ("False Positive (Benign Activity)", "false_positive"),
            ("False Negative (Missed Threat)", "false_negative"),
            ("Verified Benign", "benign_verified"),
            ("Needs Further Review", "needs_review"),
        ):
            self._feedback_verdict.addItem(label, val)
        verdict_row.addWidget(self._feedback_verdict, 1)
        self._submit_feedback_btn = GlassButton(
            "Save Feedback", variant="primary", icon_name="check"
        )
        self._submit_feedback_btn.setEnabled(False)
        self._submit_feedback_btn.clicked.connect(self._submit_feedback)
        verdict_row.addWidget(self._submit_feedback_btn)
        fb_lay.addLayout(verdict_row)

        self._feedback_notes = GlassInput("Optional analyst feedback notes (stored in SQLite)...")
        fb_lay.addWidget(self._feedback_notes)

        self._feedback_summary_lbl = QLabel("Feedback Summary: loading...")
        self._feedback_summary_lbl.setObjectName("MonoText")
        fb_lay.addWidget(self._feedback_summary_lbl)

        self._feedback_history_view = QPlainTextEdit()
        self._feedback_history_view.setReadOnly(True)
        self._feedback_history_view.setPlaceholderText("Recorded analyst verdicts appear here...")
        fb_lay.addWidget(self._feedback_history_view, 1)
        self._detail_tabs.addTab(fb_tab, "Feedback · Threshold")

        # Phase 10.2 & 10.6 Full Explainability, Behavioral Rules & Controlled Curation
        exp_tab = QWidget()
        exp_lay = QVBoxLayout(exp_tab)
        exp_lay.setContentsMargins(6, 8, 6, 6)
        exp_lay.setSpacing(6)

        cur_row = QHBoxLayout()
        self._curation_label_edit = GlassInput("Proposed label (e.g. BENIGN / DDoS)...")
        self._queue_curation_btn = GlassButton("Queue for Training Curation", variant="secondary")
        self._queue_curation_btn.setEnabled(False)
        self._queue_curation_btn.clicked.connect(self._on_queue_curation_clicked)
        self._export_curation_btn = GlassButton("Export Approved Curation", variant="secondary")
        self._export_curation_btn.clicked.connect(self._on_export_curation_clicked)
        cur_row.addWidget(self._curation_label_edit, 1)
        cur_row.addWidget(self._queue_curation_btn)
        cur_row.addWidget(self._export_curation_btn)
        exp_lay.addLayout(cur_row)

        self._explain_view = QPlainTextEdit()
        self._explain_view.setReadOnly(True)
        self._explain_view.setPlainText(
            "Select a detection to inspect complete ML/Rule/IOC explainability & uncertainty notes."
        )
        exp_lay.addWidget(self._explain_view, 1)
        self._detail_tabs.addTab(exp_tab, "Explainability · Curation")

        self._detail_tabs.setMinimumHeight(310)
        right_panel.add_widget(self._detail_tabs)

        splitter.addWidget(left_panel)
        splitter.addWidget(right_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self._root_layout.addWidget(splitter, 1)

    # ------------------------------------------------------------------
    # Data Loading & Filtering
    # ------------------------------------------------------------------

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        self.reload_all(preserve_status=True)

    def reload_all(self, *, preserve_status: bool = False) -> None:
        self._populate_model_combos()
        self._verify_selected_model(quiet=True, preserve_status=preserve_status)
        self._load_predictions()

    def _populate_model_combos(self) -> None:
        self._is_populating_combos = True
        try:
            current_header_id = self._header_model_combo.currentData()
            current_filter_id = self._model_filter_combo.currentData()
            models = self._ml.list_models(limit=100)

            self._header_model_combo.clear()
            self._model_filter_combo.clear()
            self._model_filter_combo.addItem("All Models", None)

            default_idx = 0
            for idx, m in enumerate(models):
                label = f"#{m.id} {m.model_name} {m.model_version} ({m.algorithm})"
                self._header_model_combo.addItem(label, m.id)
                self._model_filter_combo.addItem(f"{m.model_name} {m.model_version}", m.id)
                if (current_header_id is not None and m.id == current_header_id) or (
                    current_header_id is None and m.is_active
                ):
                    default_idx = idx

            if models:
                self._header_model_combo.setCurrentIndex(default_idx)
            if current_filter_id is not None:
                f_idx = self._model_filter_combo.findData(current_filter_id)
                if f_idx >= 0:
                    self._model_filter_combo.setCurrentIndex(f_idx)
        finally:
            self._is_populating_combos = False

    def _on_header_model_changed(self) -> None:
        if not self._is_populating_combos:
            self._verify_selected_model(quiet=True)

    def _verify_selected_model(self, *, quiet: bool = False, preserve_status: bool = False) -> None:
        model_id = self._header_model_combo.currentData()
        if model_id is None:
            self._model_status_badge.set_state("NO MODEL", "standby")
            self._metric_cards["model"].update_data("NONE", "Train a model in Model Laboratory")
            if not preserve_status:
                self._status_label.setText("No registered ML models found.")
            return
        try:
            meta = self._ml.validate_registered_model(int(model_id))
            self._model_status_badge.set_state("SHA-256 VERIFIED", "live")
            self._metric_cards["model"].update_data(
                f"#{meta['model_id']} VALIDATED",
                f"{meta['model_name']} {meta['model_version']} · {meta['schema_version']}",
            )
            if not preserve_status:
                self._status_label.setText(
                    f"Model verified ({meta['algorithm']} · SHA-256: {meta['sha256'][:12]}...)."
                )
            if not quiet:
                QMessageBox.information(
                    self,
                    "Model Integrity Verified",
                    f"Model '{meta['model_name']} {meta['model_version']}' passed directory "
                    f"containment, SHA-256 verification ({meta['sha256']}), and "
                    f"{meta['schema_version']} schema compatibility.",
                )
        except ModelCompatibilityError as exc:
            self._model_status_badge.set_state("INVALID", "alert")
            self._metric_cards["model"].update_data("INVALID", str(exc)[:68])
            self._status_label.setText(f"Validation error: {exc}")
            if not quiet:
                QMessageBox.warning(self, "Model Validation Failed", str(exc))

    def _on_filter_changed(self) -> None:
        if self._is_populating_combos:
            return
        self._offset = 0
        self._load_predictions()

    def _clear_filters(self) -> None:
        self._is_populating_combos = True
        try:
            self._search_edit.clear()
            self._class_combo.setCurrentIndex(0)
            self._model_filter_combo.setCurrentIndex(0)
            self._proto_combo.setCurrentIndex(0)
            self._suspicious_only_cb.setChecked(False)
            self._date_filter_cb.setChecked(False)
            self._offset = 0
        finally:
            self._is_populating_combos = False
        self._load_predictions()

    def _prev_page(self) -> None:
        if self._offset >= _PAGE_LIMIT:
            self._offset -= _PAGE_LIMIT
            self._load_predictions()

    def _next_page(self) -> None:
        if self._offset + _PAGE_LIMIT < self._total_matching:
            self._offset += _PAGE_LIMIT
            self._load_predictions()

    def _current_query_kwargs(self, *, limit: int = _PAGE_LIMIT, offset: int = 0) -> dict[str, Any]:
        d_from: datetime | None = None
        d_to: datetime | None = None
        if self._date_filter_cb.isChecked():
            q_from = self._date_from.date().toPython()
            q_to = self._date_to.date().toPython()
            d_from = datetime.combine(q_from, time.min, tzinfo=UTC)
            d_to = datetime.combine(q_to, time.max, tzinfo=UTC)
        return {
            "search_text": self._search_edit.text().strip(),
            "predicted_class": str(self._class_combo.currentData() or "ALL"),
            "model_id": self._model_filter_combo.currentData(),
            "protocol": str(self._proto_combo.currentData() or "ALL"),
            "date_from": d_from,
            "date_to": d_to,
            "suspicious_only": self._suspicious_only_cb.isChecked(),
            "limit": limit,
            "offset": offset,
        }

    def _load_predictions(self) -> None:
        res = self._ml.query_detections(**self._current_query_kwargs(offset=self._offset))
        self._rows = list(res["rows"])
        self._total_matching = int(res["total_matching"])

        # Keep class & protocol dropdown options synced with actual stored values
        self._is_populating_combos = True
        try:
            cur_cls = self._class_combo.currentData()
            self._class_combo.clear()
            self._class_combo.addItem("All Classes", "ALL")
            for c in res["distinct_classes"]:
                self._class_combo.addItem(c, c)
            idx_c = self._class_combo.findData(cur_cls)
            self._class_combo.setCurrentIndex(idx_c if idx_c >= 0 else 0)

            cur_proto = self._proto_combo.currentData()
            self._proto_combo.clear()
            self._proto_combo.addItem("All Protocols", "ALL")
            for p in res["distinct_protocols"]:
                self._proto_combo.addItem(p, p)
            idx_p = self._proto_combo.findData(cur_proto)
            self._proto_combo.setCurrentIndex(idx_p if idx_p >= 0 else 0)
        finally:
            self._is_populating_combos = False

        susp = int(res["suspicious_matching"])
        benign = int(res["benign_matching"])
        self._metric_cards["evaluated"].update_data(
            f"{self._total_matching:,}",
            "Persisted FlowPrediction records matching filter",
        )
        self._metric_cards["suspicious"].update_data(
            f"{susp:,}",
            "Non-benign ML alerts (hypothesis until verified)",
        )
        self._metric_cards["benign"].update_data(
            f"{benign:,}",
            "Benign classifications in current view",
        )

        self._update_charts(res["class_distribution"], res["timeline"])
        self._render_table()

    def _update_charts(self, class_dist: dict[str, int], timeline: list[dict[str, Any]]) -> None:
        self._dist_plot.clear()
        if not class_dist:
            self._dist_legend.setText("No evaluated flows available for distribution chart.")
        else:
            labels = list(class_dist.keys())[:10]
            counts = [class_dist[k] for k in labels]
            xs = np.arange(len(labels), dtype=float)
            brushes = [
                QColor(COLORS["accent_blue"] if k.upper() in ("BENIGN", "NORMAL") else "#FB7185")
                for k in labels
            ]
            bar_item = pg.BarGraphItem(x=xs, height=counts, width=0.55, brushes=brushes)
            self._dist_plot.addItem(bar_item)
            self._dist_plot.getPlotItem().getAxis("bottom").setTicks(
                [[(i, lbl[:12]) for i, lbl in enumerate(labels)]]
            )
            self._dist_legend.setText(" · ".join(f"{k}: {class_dist[k]:,}" for k in labels[:6]))

        self._timeline_plot.clear()
        if not timeline:
            self._timeline_legend.setText("No timestamped prediction buckets available yet.")
        else:
            xs = np.arange(len(timeline), dtype=float)
            ben = np.array([float(t["benign"]) for t in timeline], dtype=float)
            sus = np.array([float(t["suspicious"]) for t in timeline], dtype=float)
            self._timeline_plot.plot(
                xs, ben, pen=pg.mkPen("#38BDF8", width=2), symbol="o", symbolSize=4
            )
            self._timeline_plot.plot(
                xs, sus, pen=pg.mkPen("#FB7185", width=2), symbol="x", symbolSize=5
            )
            ticks = [
                (i, timeline[i]["bucket"][-5:])
                for i in range(0, len(timeline), max(1, len(timeline) // 5))
            ]
            self._timeline_plot.getPlotItem().getAxis("bottom").setTicks([ticks])
            self._timeline_legend.setText(
                f"Cyan = Benign · Coral = Suspicious ({len(timeline)} time bucket(s))"
            )

    def _render_table(self) -> None:
        has_rows = bool(self._rows)
        self._empty_widget.setVisible(not has_rows)
        self._table.setVisible(has_rows)

        start = self._offset + 1 if has_rows else 0
        end = self._offset + len(self._rows)
        self._page_info_lbl.setText(
            f"Showing {start:,}–{end:,} of {self._total_matching:,} detection(s)"
        )
        self._prev_btn.setEnabled(self._offset > 0)
        self._next_btn.setEnabled(end < self._total_matching)

        self._table.setSortingEnabled(False)
        self._table.setRowCount(len(self._rows))
        for r_idx, row in enumerate(self._rows):
            is_anomaly = row["model_type"] in ("anomaly", "anomaly_detection")
            if is_anomaly and row["anomaly_score"] is not None:
                score_txt = f"Outlier: {float(row['anomaly_score']):.4f}"
            elif row["confidence_or_probability"] is not None:
                score_txt = f"Prob: {float(row['confidence_or_probability']):.4f}"
            else:
                score_txt = "—"

            vals = [
                str(row["flow_id"]),
                str(row["src_ip"]),
                str(row["dst_ip"]),
                str(row["src_port"]) if row["src_port"] is not None else "—",
                str(row["dst_port"]) if row["dst_port"] is not None else "—",
                str(row["protocol"]),
                str(row["predicted_class"]),
                score_txt,
                f"{row['model_name']} {row['model_version']}",
                str(row["predicted_at"]),
            ]
            is_sus = str(row["predicted_class"]).upper() not in ("BENIGN", "NORMAL")
            for c_idx, txt in enumerate(vals):
                item = QTableWidgetItem(txt)
                if c_idx == 0:
                    item.setData(Qt.ItemDataRole.UserRole, row["prediction_id"])
                if c_idx == 6:
                    item.setForeground(QColor("#FB7185" if is_sus else "#34D399"))
                self._table.setItem(r_idx, c_idx, item)
        self._table.setSortingEnabled(True)

        if has_rows:
            self._table.selectRow(0)
        else:
            self._clear_detail_panel()

    def _clear_detail_panel(self) -> None:
        self._selected_bundle = None
        self._selected_row = None
        self._flow_btn.setEnabled(False)
        self._investigate_btn.setEnabled(False)
        self._incident_btn.setEnabled(False)
        self._submit_feedback_btn.setEnabled(False)
        self._overview_view.setPlainText("No detection selected.")
        self._features_table.setRowCount(0)
        self._links_view.setPlainText("No detection selected.")
        self._thresh_preview_lbl.setText("Select a detection to preview threshold decision.")
        self._feedback_history_view.setPlainText("")

    def _on_row_selected(self) -> None:
        selected = self._table.selectedItems()
        if not selected:
            self._clear_detail_panel()
            return
        row_idx = selected[0].row()
        id_item = self._table.item(row_idx, 0)
        if id_item is None:
            return
        pred_id = id_item.data(Qt.ItemDataRole.UserRole)
        if pred_id is None:
            return
        bundle = self._ml.get_detection_detail_bundle(int(pred_id))
        if bundle is None:
            self._clear_detail_panel()
            return

        self._selected_bundle = bundle
        self._selected_row = next(
            (r for r in self._rows if int(r["prediction_id"]) == int(pred_id)), None
        )
        self._flow_btn.setEnabled(bundle.get("flow") is not None)
        self._investigate_btn.setEnabled(self._selected_row is not None)
        self._incident_btn.setEnabled(self._selected_row is not None)
        self._submit_feedback_btn.setEnabled(True)
        self._queue_curation_btn.setEnabled(True)
        self._render_detail_panel(bundle)
        self._update_threshold_preview()
        self._refresh_feedback_panel(int(pred_id))
        self._refresh_explainability_panel(int(pred_id))

    def _render_detail_panel(self, bundle: dict[str, Any]) -> None:
        pred = bundle["prediction"]
        flow = bundle.get("flow")
        model = bundle.get("model")
        exp = bundle.get("experiment")
        feat = bundle.get("flow_feature")
        incidents = bundle.get("related_incidents", [])
        investigations = bundle.get("related_investigations", [])
        evidence = bundle.get("related_evidence", [])
        agent_runs = bundle.get("related_agent_runs", [])

        is_anomaly = pred.model_type in ("anomaly", "anomaly_detection")
        prob_line = (
            "N/A — Unsupervised Anomaly Model (does not emit calibrated attack probability)"
            if is_anomaly
            else (
                f"{pred.confidence_or_probability:.4f} (threshold={pred.decision_threshold})"
                if pred.confidence_or_probability is not None
                else "Unavailable"
            )
        )
        anomaly_line = (
            f"{pred.anomaly_score:.4f} (Uncalibrated IsolationForest outlier score — "
            "NOT an attack probability)"
            if is_anomaly and pred.anomaly_score is not None
            else ("N/A — Supervised Classification Model" if not is_anomaly else "Unavailable")
        )
        probs_map = _safe_json(pred.probabilities_json, {})
        confirmed_inc = [i for i in incidents if i.confirmation_state == "Confirmed"]
        epistemic_note = (
            f"VERIFIED INCIDENT EXISTS ({confirmed_inc[0].incident_uid})"
            if confirmed_inc
            else "ML PREDICTION HYPOTHESIS ONLY (Not a confirmed security incident)"
        )

        lines = [
            "=== Epistemic Posture ===",
            f"Status: {epistemic_note}",
            "",
            "=== Flow & Prediction ===",
            f"Flow ID: #{pred.flow_id} | Prediction UID: {pred.prediction_uid}",
            (
                f"Endpoints: {flow.src_ip}:{flow.src_port or '—'} -> "
                f"{flow.dst_ip}:{flow.dst_port or '—'} ({flow.protocol})"
                if flow is not None
                else "Flow record missing"
            ),
            (
                f"Traffic: {flow.total_packets:,} pkts · {flow.total_bytes:,} B · "
                f"{flow.duration_sec:.4f}s"
                if flow is not None
                else ""
            ),
            f"Predicted Class: {pred.predicted_class}",
            "",
            "=== Score Separation ===",
            f"Supervised Probability: {prob_line}",
            f"Unsupervised Anomaly Score: {anomaly_line}",
            f"Class Probabilities: {json.dumps(probs_map) if probs_map else 'None'}",
            "",
            "=== Model & Validation ===",
            f"Model: {pred.model_name} {pred.model_version} (#{pred.model_id}, {pred.model_type})",
            f"Algorithm: {model.algorithm if model else '—'} | Experiment: #{pred.experiment_id}",
            (
                f"Validation: {model.validation_status if model else 'unknown'} | "
                f"Schema OK: {pred.schema_compatibility_ok}"
            ),
            f"SHA-256: {model.artifact_sha256[:24] + '...' if model else 'unavailable'}",
            (
                "Evaluated At: "
                f"{pred.predicted_at.isoformat(timespec='seconds') if pred.predicted_at else '—'}"
            ),
        ]
        self._overview_view.setPlainText("\n".join(line for line in lines if line is not None))

        # Feature Drivers Table (model importances joined with flow canonical values)
        feat_vals = _safe_json(feat.normalized_features_json, {}) if feat is not None else {}
        imp_raw = _safe_json(exp.feature_importance_json, []) if exp is not None else []
        imp_map: dict[str, float] = {}
        if isinstance(imp_raw, list):
            for entry in imp_raw:
                if isinstance(entry, dict) and entry.get("feature"):
                    imp_map[str(entry["feature"])] = float(entry.get("importance", 0.0))

        ordered_names = list(imp_map.keys()) or list(feat_vals.keys())
        for name in feat_vals:
            if name not in imp_map:
                ordered_names.append(name)

        self._features_table.setRowCount(len(ordered_names))
        for idx, fname in enumerate(ordered_names):
            val = feat_vals.get(fname, "—")
            val_str = f"{val:.4f}" if isinstance(val, float) else str(val)
            imp_val = f"{imp_map[fname]:.5f}" if fname in imp_map else "—"
            self._features_table.setItem(idx, 0, QTableWidgetItem(fname))
            self._features_table.setItem(idx, 1, QTableWidgetItem(val_str))
            self._features_table.setItem(idx, 2, QTableWidgetItem(imp_val))

        # Evidence, Agent Interpretations & Case Links
        case_lines = [
            f"Related Incidents ({len(incidents)}):",
        ]
        for inc in incidents:
            case_lines.append(
                f"  • [{inc.incident_uid}] {inc.title} "
                f"({inc.severity} · {inc.status} · {inc.confirmation_state})"
            )
        if not incidents:
            case_lines.append("  • None linked yet.")

        case_lines.extend(["", f"Related Investigations ({len(investigations)}):"])
        for inv in investigations:
            case_lines.append(
                f"  • [{inv.investigation_uid}] {inv.title} ({inv.status} · {inv.request_type})"
            )
        if not investigations:
            case_lines.append("  • None matching this flow/model.")

        case_lines.extend(["", f"Agent Interpretations ({len(agent_runs)}):"])
        for run in agent_runs:
            case_lines.append(
                f"  • Run #{run.id} [{run.agent_name}] ({run.execution_mode}): {run.summary[:160]}"
            )
        if not agent_runs:
            case_lines.append("  • No agent interpretations recorded for this flow yet.")

        case_lines.extend(["", f"Centralized Evidence ({len(evidence)}):"])
        for ev in evidence:
            case_lines.append(
                f"  • [{ev.epistemic_tier}] {ev.original_source_ref}: {ev.description[:140]}"
            )
        if not evidence:
            case_lines.append("  • No centralized incident evidence entries yet.")

        self._links_view.setPlainText("\n".join(case_lines))

    # ------------------------------------------------------------------
    # Actions & Workers
    # ------------------------------------------------------------------

    def _run_scoring_worker(self) -> None:
        if self._active_worker is not None:
            return
        model_id = self._header_model_combo.currentData()
        if model_id is None:
            QMessageBox.information(
                self,
                "No Registered Model",
                "Train and validate a model in Model Laboratory first before scoring flows.",
            )
            return

        worker = MLInferenceWorker(self._ml, int(model_id))
        self._active_worker = worker
        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_scoring_completed)
        worker.failed.connect(self._on_scoring_failed)
        worker.cancelled.connect(self._on_scoring_cancelled)
        worker.finished.connect(self._on_worker_finished)

        self._score_btn.setEnabled(False)
        self._cancel_btn.setVisible(True)
        self._progress_bar.setVisible(True)
        self._progress_bar.setValue(0)
        self._workers.start_worker(worker)

    def _cancel_scoring(self) -> None:
        if self._active_worker is not None:
            self._active_worker.request_cancel()

    def _on_worker_progress(self, pct: int, msg: str) -> None:
        self._progress_bar.setValue(pct)
        self._status_label.setText(msg)

    def _on_scoring_completed(self, summary: dict[str, Any]) -> None:
        self._status_label.setText(
            f"Scored {summary.get('evaluated_count', 0)} flow(s); "
            f"suspicious={summary.get('suspicious_count', 0)} "
            f"(new={summary.get('newly_evaluated_count', 0)}, "
            f"reused={summary.get('reused_count', 0)})."
        )
        self._load_predictions()
        self.detections_updated.emit()

    def _on_scoring_failed(self, err: str) -> None:
        self._status_label.setText(f"Scoring failed: {err}")
        QMessageBox.warning(self, "ML Scoring Error", err)

    def _on_scoring_cancelled(self, msg: str) -> None:
        self._status_label.setText(msg or "Scoring cancelled.")

    def _on_worker_finished(self) -> None:
        self._active_worker = None
        self._score_btn.setEnabled(True)
        self._cancel_btn.setVisible(False)
        self._progress_bar.setVisible(False)

    def _open_flow_details(self) -> None:
        if self._selected_bundle is None:
            return
        dlg = _FlowMetadataDialog(self._selected_bundle, parent=self)
        dlg.exec()

    def _launch_investigation_from_detection(self) -> None:
        if self._selected_row is None:
            return
        row = self._selected_row
        focus = str(row["src_ip"] or row["dst_ip"] or "").strip()
        self.investigate_detection_requested.emit(
            {
                "title": (
                    f"Detection Triage ({row['predicted_class']}): "
                    f"{row['src_ip']} -> {row['dst_ip']}"
                ),
                "request_type": "ml_threat_audit",
                "focus_indicator": focus,
                "model_id": int(row["model_id"]),
                "flow_id": int(row["flow_id"]),
                "prediction_uid": str(row["prediction_uid"]),
            }
        )

    def _create_or_link_incident(self) -> None:
        if self._selected_row is None:
            return
        row = self._selected_row
        open_incidents = [
            inc
            for inc in self._incidents.list_incidents(limit=100)
            if inc.status not in ("Resolved", "Closed")
        ]
        dlg = _DetectionIncidentDialog(row=row, open_incidents=open_incidents, parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        analyst = dlg.analyst_edit.text().strip() or "Local Analyst"
        note = dlg.note_edit.toPlainText().strip()
        try:
            if dlg.mode_combo.currentData() == "create":
                inc = self._incidents.create_manual_incident(
                    IncidentCreateRequest(
                        title=dlg.title_edit.text().strip(),
                        description=note,
                        category="ML Threat Detection",
                        severity=dlg.severity_combo.currentData(),
                        confirmation_state="Suspected",
                        assigned_analyst=analyst,
                    )
                )
                target_id = inc.id
            else:
                target_id = int(dlg.existing_combo.currentData())

            self._incidents.add_manual_evidence(
                target_id,
                ManualEvidenceRequest(
                    evidence_type="ml_prediction",
                    epistemic_tier="ml_predictions",
                    source_reference=str(row["prediction_uid"]),
                    description=(
                        f"ML prediction {row['predicted_class']} on flow #{row['flow_id']} "
                        f"({row['src_ip']} -> {row['dst_ip']}, model={row['model_name']}). "
                        f"{note}"
                    )[:4000],
                    payload=row,
                ),
                author=analyst,
            )
            self._status_label.setText(
                f"Attached detection {row['prediction_uid']} to incident #{target_id} (Suspected)."
            )
            self._on_row_selected()
            self.detections_updated.emit()
            self.incident_created_or_linked.emit(target_id)
        except Exception as exc:
            QMessageBox.warning(self, "Incident Error", str(exc))

    def _export_filtered(self, fmt: str) -> None:
        if not self._rows:
            QMessageBox.information(
                self, "Nothing to Export", "There are no filtered detections to export."
            )
            return
        default_name = f"aegis_detections_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.{fmt}"
        start_dir = str(self._ml._paths.reports_dir / default_name)
        file_filter = "CSV Files (*.csv)" if fmt == "csv" else "JSON Files (*.json)"
        chosen, _ = QFileDialog.getSaveFileName(
            self, "Export Filtered Detections", start_dir, file_filter
        )
        if not chosen:
            return
        try:
            out_path = self._ml.export_detections(
                self._rows, output_path=chosen, fmt=fmt, allow_overwrite=True
            )
            self._status_label.setText(f"Exported {len(self._rows)} detections to {out_path.name}")
            QMessageBox.information(
                self,
                "Export Complete",
                f"Safely exported {len(self._rows)} detection(s) to:\n{out_path}",
            )
        except Exception as exc:
            QMessageBox.warning(self, "Export Error", str(exc))

    def _update_threshold_preview(self) -> None:
        if not self._selected_bundle:
            self._thresh_preview_lbl.setText("Select a detection to preview threshold decision.")
            return
        pred = self._selected_bundle["prediction"]
        is_anomaly = pred.model_type in ("anomaly", "anomaly_detection")
        raw_val = pred.anomaly_score if is_anomaly else pred.confidence_or_probability
        if raw_val is None:
            self._thresh_preview_lbl.setText("Numeric raw score unavailable for preview.")
            return
        preview_t = float(self._thresh_spin.value())
        margin = float(raw_val) - preview_t
        verdict = "ALERT TRIGGERED" if margin >= 0.0 else "BELOW THRESHOLD"
        kind = "Uncalibrated Anomaly Score" if is_anomaly else "Model Probability"
        self._thresh_preview_lbl.setText(
            f"{verdict}: {kind} {raw_val:.4f} vs {preview_t:.2f} (margin {margin:+.4f})"
        )

    def _refresh_feedback_panel(self, prediction_id: int) -> None:
        summary = self._ml.get_detection_feedback_summary()
        self._feedback_summary_lbl.setText(
            f"Feedback Totals — TP: {summary.get('true_positive', 0)} · "
            f"FP: {summary.get('false_positive', 0)} · "
            f"FN: {summary.get('false_negative', 0)} · "
            f"Benign: {summary.get('benign_verified', 0)}"
        )
        items = self._ml.list_detection_feedback(prediction_id=prediction_id, limit=10)
        if not items:
            self._feedback_history_view.setPlainText(
                "No analyst feedback recorded for this prediction yet."
            )
            return
        lines = [
            f"[{it.created_at.isoformat(timespec='seconds') if it.created_at else ''}] "
            f"{it.verdict.upper()} by {it.analyst_name}: {it.notes or '(no notes)'}"
            for it in items
        ]
        self._feedback_history_view.setPlainText("\n".join(lines))

    def _submit_feedback(self) -> None:
        if not self._selected_bundle:
            return
        pred = self._selected_bundle["prediction"]
        verdict = str(self._feedback_verdict.currentData() or "needs_review")
        notes = self._feedback_notes.text().strip()
        try:
            self._ml.record_detection_feedback(
                prediction_id=pred.id,
                verdict=verdict,
                notes=notes,
            )
            self._feedback_notes.clear()
            self._refresh_feedback_panel(pred.id)
            self._status_label.setText(
                f"Saved analyst feedback '{verdict}' for prediction #{pred.id}."
            )
        except Exception as exc:
            QMessageBox.warning(self, "Feedback Error", str(exc))

    def _run_behavioral_rules(self) -> None:
        if self._rules is None:
            return
        try:
            hits = self._rules.evaluate_stored_flows(limit=500, persist_matches=True)
            self._status_label.setText(
                f"Deterministic rule engine evaluated flows: {len(hits)} hit(s) recorded."
            )
            if self._selected_bundle:
                self._refresh_explainability_panel(int(self._selected_bundle["prediction"].id))
            self.detections_updated.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Rules Engine Error", str(exc))

    def _refresh_explainability_panel(self, prediction_id: int) -> None:
        try:
            exp = self._ml.get_full_detection_explainability(prediction_id)
            curation_items = self._ml.list_curation_samples(limit=15)
            lines = [
                f"Endpoint: {exp['endpoint']}",
                f"Model: {exp['model_attribution']['model_name']} "
                f"{exp['model_attribution']['model_version']} "
                f"({exp['model_attribution']['promotion_stage']})",
                f"Calibration: {exp['calibration_and_threshold']['calibration_method']} | "
                f"Decision: {exp['calibration_and_threshold']['threshold_decision']} "
                f"(threshold={exp['calibration_and_threshold']['decision_threshold']})",
                f"Matched Behavioral Rules ({len(exp['matched_rules'])}):",
                *[
                    f"  • [{r['rule_uid']}] {r['severity']}: {r['explanation']}"
                    for r in exp["matched_rules"][:4]
                ],
                f"Matched Local IOCs ({len(exp['matched_iocs'])}):",
                *[
                    f"  • {i['indicator']} ({i['source']} · {i['threat_type']})"
                    for i in exp["matched_iocs"][:4]
                ],
                f"Top Canonical Features: {json.dumps(exp['canonical_feature_values'])}",
                "Uncertainty Notes:",
                *[f"  - {u}" for u in exp["uncertainty_notes"]],
                f"Controlled Curation Queue ({len(curation_items)} sample(s), "
                "manual approval required):",
                *[
                    f"  • [{c.review_status.upper()}] pred#{c.prediction_id} -> "
                    f"{c.proposed_label} ({c.analyst_verdict})"
                    for c in curation_items[:5]
                ],
                f"Guardrail: {exp['non_causal_warning']}",
            ]
            self._explain_view.setPlainText("\n".join(lines))
        except Exception as exc:
            self._explain_view.setPlainText(f"Explainability unavailable: {exc}")

    def _on_queue_curation_clicked(self) -> None:
        if not self._selected_bundle:
            return
        pred = self._selected_bundle["prediction"]
        proposed = self._curation_label_edit.text().strip() or pred.predicted_class
        verdict = str(self._feedback_verdict.currentData() or "needs_review")
        try:
            rec = self._ml.queue_curation_sample(
                prediction_id=pred.id,
                proposed_label=proposed,
                analyst_verdict=verdict,
                notes=self._feedback_notes.text().strip(),
            )
            self._curation_label_edit.clear()
            self._refresh_explainability_panel(pred.id)
            self._status_label.setText(
                f"Queued sample {rec.sample_uid[:8]} ({rec.review_status}) — models unchanged."
            )
        except Exception as exc:
            QMessageBox.warning(self, "Curation Error", str(exc))

    def _on_export_curation_clicked(self) -> None:
        try:
            out = self._ml.export_approved_curation_dataset()
            QMessageBox.information(
                self,
                "Curated Dataset Exported",
                f"Exported {out['exported_count']} approved sample(s) to:\n{out['file_path']}",
            )
        except Exception as exc:
            QMessageBox.information(self, "Curated Export", str(exc))
