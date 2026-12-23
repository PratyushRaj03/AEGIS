"""Model Laboratory workstation page for ML training, evaluation, and model registry."""

from __future__ import annotations

import json

import pyqtgraph as pg
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.ml.trainer import SUPPORTED_ALGORITHMS, TrainingConfig
from app.services.ml_service import MLService
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.chart_theme import style_plot_widget
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.glass import (
    GlassButton,
    GlassInput,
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
from app.workers.ml_workers import (
    CrossDatasetEvaluationWorker,
    GeneralizationAuditWorker,
    MLTrainingWorker,
    ModelBenchmarkWorker,
)


class ModelLaboratoryPage(BasePage):
    """Phase 3 workstation for leakage-safe ML training, evaluation, and registry control."""

    models_updated = Signal()

    def __init__(
        self,
        ml_service: MLService,
        worker_coordinator: WorkerCoordinator,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._ml = ml_service
        self._workers = worker_coordinator
        self._active_worker: (
            MLTrainingWorker
            | CrossDatasetEvaluationWorker
            | GeneralizationAuditWorker
            | ModelBenchmarkWorker
            | None
        ) = None
        self._metric_cards: dict[str, GlassCard] = {}
        self._dataset_ids: list[int] = []
        self._experiment_ids: list[int] = []
        self._model_ids: list[int] = []
        self._cross_eval_ids: list[int] = []
        self._gen_report_ids: list[int] = []
        self._bench_model_ids: list[int] = []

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

        self._build_status_strip()
        self._build_overview_cards()
        self._build_tabs()

    # ------------------------------------------------------------------
    # Top Control Strip & Overview Cards
    # ------------------------------------------------------------------

    def _build_status_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        outer = QVBoxLayout(strip)
        outer.setContentsMargins(14, 10, 14, 10)
        outer.setSpacing(8)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        row1.addWidget(GlassBadge("SCHEMA: aegis.flow.v1", "info"))

        self._dataset_readiness_lbl = QLabel("Checking imported datasets...")
        self._dataset_readiness_lbl.setObjectName("MutedText")
        self._dataset_readiness_lbl.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        row1.addWidget(self._dataset_readiness_lbl, 1)

        self._cancel_btn = GlassButton("Cancel Training", variant="danger", icon_name="cancel")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)
        row1.addWidget(self._cancel_btn)

        refresh_btn = GlassButton("Refresh", variant="secondary", icon_name="refresh")
        refresh_btn.clicked.connect(self.reload_all_views)
        row1.addWidget(refresh_btn)
        outer.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self._status_lbl = QLabel("Ready. Train Scikit-learn classifiers or Isolation Forest.")
        self._status_lbl.setObjectName("MutedText")
        self._status_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        row2.addWidget(self._status_lbl, 1)

        self._progress_bar = QProgressBar()
        self._progress_bar.setValue(0)
        self._progress_bar.setFixedWidth(220)
        row2.addWidget(self._progress_bar)
        outer.addLayout(row2)

        self._error_banner = QLabel("")
        self._error_banner.setWordWrap(True)
        self._error_banner.setVisible(False)
        self._error_banner.setStyleSheet(
            f"background-color: {COLORS['accent_red_dim']};"
            f"color: {COLORS['accent_red']};"
            "border: 1px solid #642128;"
            "border-radius: 4px;"
            "padding: 6px 10px;"
            "font-size: 12px;"
        )
        outer.addWidget(self._error_banner)

        self._root_layout.addWidget(strip)

    def _build_overview_cards(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(10)

        specs = (
            ("models", "Registered Models", "0", "No validated models", False),
            ("experiments", "Experiments", "0", "0 completed runs", False),
            ("best_f1", "Best Test F1", "N/A", "Held-out evaluation", False),
            ("schema", "Feature Schema", "aegis.flow.v1", "24 canonical fields", False),
        )
        for col, (key, title, val, detail, is_demo) in enumerate(specs):
            card = GlassCard(title, val, detail, state="planned", is_demo=is_demo)
            self._metric_cards[key] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)

        self._root_layout.addLayout(grid)

    def _build_tabs(self) -> None:
        self._tabs = QTabWidget()
        apply_glass_tabs(self._tabs)
        self._tabs.addTab(self._build_overview_tab(), "Model Overview")
        self._tabs.addTab(self._build_training_tab(), "Training Workspace")
        self._tabs.addTab(self._build_evaluation_tab(), "Evaluation Workspace")
        self._tabs.addTab(self._build_cross_dataset_tab(), "Cross-Dataset Audit")
        self._tabs.addTab(self._build_generalization_tab(), "Generalization Analysis")
        self._tabs.addTab(self._build_benchmark_tab(), "Benchmark · Calibration · Drift")
        self._tabs.addTab(self._build_registry_tab(), "Model Registry")
        self._root_layout.addWidget(self._tabs, 1)

    # ------------------------------------------------------------------
    # Tab 1: Model Overview
    # ------------------------------------------------------------------

    def _build_overview_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(12)

        self._overview_empty = EmptyStateWidget(
            "No Trained Models Registered Yet",
            (
                "Import a labeled cybersecurity CSV dataset (e.g., CICIDS2017 or UNSW-NB15) "
                "in Network Monitor, then configure and run a training job in the Training "
                "Workspace. AEGIS never fabricates model metrics or weights."
            ),
            badge_text="EMPTY · NO ARTIFACTS",
            badge_variant="planned",
        )
        layout.addWidget(self._overview_empty)

        self._overview_panel = GlassPanel(
            "Model Portfolio & Latest Held-Out Performance",
            badge_text="LIVE REGISTRY",
            badge_variant="live",
        )
        self._overview_table = GlassTable(
            0,
            7,
            headers=[
                "Model Name",
                "Version",
                "Type",
                "Algorithm",
                "Dataset",
                "Status",
                "Test Metric",
            ],
        )
        self._overview_table.setMinimumHeight(240)
        hdr = self._overview_table.horizontalHeader()
        for col in (1, 2, 3, 5, 6):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._overview_panel.body_layout.addWidget(self._overview_table)
        layout.addWidget(self._overview_panel)
        layout.addStretch(1)
        return tab

    # ------------------------------------------------------------------
    # Tab 2: Training Workspace
    # ------------------------------------------------------------------

    def _build_training_tab(self) -> QWidget:
        tab = QWidget()
        layout = QGridLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(12)

        cfg_panel = GlassPanel(
            "Experiment & Training Configuration",
            badge_text="LEAKAGE-SAFE",
            badge_variant="info",
        )
        form = QFormLayout()
        form.setSpacing(8)

        self._train_dataset_combo = QComboBox()
        form.addRow("Imported Dataset:", self._train_dataset_combo)

        self._model_name_input = GlassInput("Model name", text="aegis_flow_classifier")
        form.addRow("Model Name:", self._model_name_input)

        self._algorithm_combo = QComboBox()
        for key, meta in SUPPORTED_ALGORITHMS.items():
            self._algorithm_combo.addItem(f"{meta['label']} ({key})", key)
        self._algorithm_combo.currentIndexChanged.connect(self._on_algorithm_changed)
        form.addRow("Algorithm:", self._algorithm_combo)

        self._split_combo = QComboBox()
        self._split_combo.addItems(["auto", "group_stratified", "stratified", "time_ordered"])
        form.addRow("Split Strategy:", self._split_combo)

        self._feature_set_combo = QComboBox()
        self._feature_set_combo.addItem("Canonical 24 Features (aegis.flow.v1)", "all_24")
        self._feature_set_combo.addItem(
            "Port-Agnostic 22 Features (exclude src/dst_port)", "port_agnostic_22"
        )
        form.addRow("Feature Set:", self._feature_set_combo)

        self._scaler_combo = QComboBox()
        self._scaler_combo.addItem("None", "none")
        self._scaler_combo.addItem("RobustScaler (train-only)", "robust")
        self._scaler_combo.addItem("StandardScaler (train-only)", "standard")
        form.addRow("Numeric Scaler:", self._scaler_combo)

        self._seed_spin = QSpinBox()
        self._seed_spin.setRange(0, 999999)
        self._seed_spin.setValue(42)
        form.addRow("Random Seed:", self._seed_spin)

        self._val_size_spin = QDoubleSpinBox()
        self._val_size_spin.setRange(0.05, 0.35)
        self._val_size_spin.setSingleStep(0.05)
        self._val_size_spin.setValue(0.15)
        form.addRow("Validation Split:", self._val_size_spin)

        self._test_size_spin = QDoubleSpinBox()
        self._test_size_spin.setRange(0.05, 0.35)
        self._test_size_spin.setSingleStep(0.05)
        self._test_size_spin.setValue(0.20)
        form.addRow("Test Split:", self._test_size_spin)

        self._estimators_spin = QSpinBox()
        self._estimators_spin.setRange(10, 500)
        self._estimators_spin.setSingleStep(10)
        self._estimators_spin.setValue(100)
        form.addRow("Estimators / Iter:", self._estimators_spin)

        self._depth_spin = QSpinBox()
        self._depth_spin.setRange(2, 64)
        self._depth_spin.setValue(16)
        form.addRow("Max Depth:", self._depth_spin)

        self._contamination_spin = QDoubleSpinBox()
        self._contamination_spin.setRange(0.001, 0.45)
        self._contamination_spin.setDecimals(3)
        self._contamination_spin.setSingleStep(0.01)
        self._contamination_spin.setValue(0.05)
        self._contamination_spin.setEnabled(False)
        form.addRow("Anomaly Contamination:", self._contamination_spin)

        self._balanced_cb = GlassToggle("Use class_weight='balanced' (supervised)", checked=True)
        form.addRow("Imbalance Handling:", self._balanced_cb)

        self._dedup_cb = GlassToggle("Deduplicate feature vectors before splitting", checked=True)
        form.addRow("Leakage Prevention:", self._dedup_cb)

        self._scale_cb = GlassToggle("Apply StandardScaler (fit on X_train only)", checked=False)
        form.addRow("Scaling:", self._scale_cb)

        cfg_panel.body_layout.addLayout(form)

        btn_row = QHBoxLayout()
        self._start_train_btn = GlassButton(
            "Start Training Job", variant="primary", icon_name="models"
        )
        self._start_train_btn.clicked.connect(self._on_start_training_clicked)
        btn_row.addWidget(self._start_train_btn)
        btn_row.addStretch(1)
        cfg_panel.body_layout.addLayout(btn_row)

        layout.addWidget(cfg_panel, 0, 0)

        log_panel = GlassPanel(
            "Training Execution & Data Leakage Audit Output",
            badge_text="REPRODUCIBLE LOG",
            badge_variant="live",
        )
        self._train_output_viewer = QPlainTextEdit()
        self._train_output_viewer.setObjectName("DetailViewer")
        self._train_output_viewer.setReadOnly(True)
        self._train_output_viewer.setPlainText(
            "Select an imported CSV dataset and click 'Start Training Job'.\n"
            "Preprocessing transformations are fit strictly on the training split; "
            "the held-out test set remains untouched during preprocessing and threshold selection."
        )
        log_panel.body_layout.addWidget(self._train_output_viewer, 1)
        layout.addWidget(log_panel, 0, 1)

        layout.setColumnStretch(0, 1)
        layout.setColumnStretch(1, 1)
        return tab

    # ------------------------------------------------------------------
    # Tab 3: Evaluation Workspace
    # ------------------------------------------------------------------

    def _build_evaluation_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        selector_row = QHBoxLayout()
        lbl = QLabel("Experiment Run:")
        lbl.setObjectName("MutedText")
        selector_row.addWidget(lbl)

        self._eval_exp_combo = QComboBox()
        self._eval_exp_combo.currentIndexChanged.connect(self._on_experiment_selected)
        selector_row.addWidget(self._eval_exp_combo, 1)
        layout.addLayout(selector_row)

        # Split comparison + Confusion matrix
        top_grid = QGridLayout()
        top_grid.setSpacing(10)

        split_panel = GlassPanel(
            "Train vs Validation vs Test Metrics",
            badge_text="HELD-OUT TEST",
            badge_variant="live",
        )
        self._split_metrics_table = GlassTable(
            0, 4, headers=["Metric", "Train", "Validation", "Final Test"]
        )
        self._split_metrics_table.setMinimumHeight(180)
        s_hdr = self._split_metrics_table.horizontalHeader()
        s_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3):
            s_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        split_panel.body_layout.addWidget(self._split_metrics_table)
        top_grid.addWidget(split_panel, 0, 0)

        cm_panel = GlassPanel(
            "Confusion Matrix (Final Test Split)",
            badge_text="EVALUATION",
            badge_variant="info",
        )
        self._cm_table = GlassTable(0, 0)
        self._cm_table.setMinimumHeight(180)
        cm_panel.body_layout.addWidget(self._cm_table)
        top_grid.addWidget(cm_panel, 0, 1)
        top_grid.setColumnStretch(0, 1)
        top_grid.setColumnStretch(1, 1)
        layout.addLayout(top_grid)

        # Class-wise metrics + Leakage audit
        mid_grid = QGridLayout()
        mid_grid.setSpacing(10)

        class_panel = GlassPanel(
            "Per-Class Test Classification Report",
            badge_text="CLASS METRICS",
            badge_variant="info",
        )
        self._class_report_table = GlassTable(
            0, 5, headers=["Class", "Precision", "Recall", "F1-Score", "Support"]
        )
        self._class_report_table.setMinimumHeight(140)
        c_hdr = self._class_report_table.horizontalHeader()
        c_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3, 4):
            c_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        class_panel.body_layout.addWidget(self._class_report_table)
        mid_grid.addWidget(class_panel, 0, 0)

        audit_panel = GlassPanel(
            "Leakage Audit & Threshold Provenance",
            badge_text="AUDIT",
            badge_variant="live",
        )
        self._eval_audit_viewer = QPlainTextEdit()
        self._eval_audit_viewer.setObjectName("DetailViewer")
        self._eval_audit_viewer.setReadOnly(True)
        self._eval_audit_viewer.setMinimumHeight(140)
        audit_panel.body_layout.addWidget(self._eval_audit_viewer)
        mid_grid.addWidget(audit_panel, 0, 1)
        mid_grid.setColumnStretch(0, 1)
        mid_grid.setColumnStretch(1, 1)
        layout.addLayout(mid_grid)

        # PyQtGraph comparison + Feature importance
        chart_grid = QGridLayout()
        chart_grid.setSpacing(10)

        self._cmp_plot = pg.PlotWidget()
        style_plot_widget(
            self._cmp_plot, title="Model Comparison (Test F1 / ROC-AUC)", y_label="Score"
        )
        self._cmp_plot.setMinimumHeight(180)
        chart_grid.addWidget(self._cmp_plot, 0, 0)

        self._fi_plot = pg.PlotWidget()
        style_plot_widget(self._fi_plot, title="Top Feature Importances", y_label="Importance")
        self._fi_plot.setMinimumHeight(180)
        chart_grid.addWidget(self._fi_plot, 0, 1)

        chart_grid.setColumnStretch(0, 1)
        chart_grid.setColumnStretch(1, 1)
        layout.addLayout(chart_grid)
        return tab

    # ------------------------------------------------------------------
    # Tab 4: Cross-Dataset Generalization Audit
    # ------------------------------------------------------------------

    def _build_cross_dataset_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        cfg_panel = GlassPanel(
            "Cross-Dataset Generalization Runner (Zero Leakage)",
            badge_text="BINARY TRANSFER",
            badge_variant="info",
        )
        form = QFormLayout()
        form.setSpacing(6)

        self._cross_mode_combo = QComboBox()
        self._cross_mode_combo.addItem(
            "Train binary (BENIGN/ATTACK) model on Source -> Evaluate on External",
            "train_and_evaluate",
        )
        self._cross_mode_combo.addItem(
            "Evaluate existing Registered Model on External Dataset",
            "evaluate_existing",
        )
        self._cross_mode_combo.currentIndexChanged.connect(self._on_cross_mode_changed)
        form.addRow("Evaluation Mode:", self._cross_mode_combo)

        self._cross_source_combo = QComboBox()
        form.addRow("Source Training Dataset:", self._cross_source_combo)

        self._cross_model_combo = QComboBox()
        self._cross_model_combo.setEnabled(False)
        form.addRow("Selected Model:", self._cross_model_combo)

        self._cross_external_combo = QComboBox()
        form.addRow("External Evaluation Dataset:", self._cross_external_combo)

        self._cross_exp_name_input = GlassInput(
            "Optional name, e.g. Experiment A: Morning -> Afternoon DDoS"
        )
        form.addRow("Experiment Title:", self._cross_exp_name_input)

        lbl_map = QLabel("BENIGN -> BENIGN  |  Bot -> ATTACK  |  DDoS -> ATTACK (audit-isolated)")
        lbl_map.setObjectName("MutedText")
        form.addRow("Label Mapping:", lbl_map)

        btn_row = QHBoxLayout()
        self._run_cross_btn = GlassButton(
            "Run Cross-Dataset Evaluation", variant="primary", icon_name="models"
        )
        self._run_cross_btn.clicked.connect(self._on_run_cross_eval_clicked)
        btn_row.addWidget(self._run_cross_btn)
        btn_row.addStretch(1)
        form.addRow("", btn_row)
        cfg_panel.body_layout.addLayout(form)
        layout.addWidget(cfg_panel)

        # Saved Cross-Dataset Evaluation selector
        sel_row = QHBoxLayout()
        sel_lbl = QLabel("Completed Audits:")
        sel_lbl.setObjectName("MutedText")
        sel_row.addWidget(sel_lbl)
        self._cross_eval_combo = QComboBox()
        self._cross_eval_combo.currentIndexChanged.connect(self._on_cross_eval_selected)
        sel_row.addWidget(self._cross_eval_combo, 1)
        self._cross_status_lbl = QLabel("Status: No cross-dataset audits run yet")
        self._cross_status_lbl.setObjectName("MutedText")
        sel_row.addWidget(self._cross_status_lbl)
        layout.addLayout(sel_row)

        # Comparison Metrics + Confusion Matrix
        top_grid = QGridLayout()
        top_grid.setSpacing(10)

        metrics_panel = GlassPanel(
            "In-Domain Test vs Cross-Dataset Metrics",
            badge_text="NO EXTERNAL REFIT",
            badge_variant="live",
        )
        self._cross_metrics_table = GlassTable(
            0, 4, headers=["Metric", "In-Domain Test", "Cross-Dataset", "Delta"]
        )
        self._cross_metrics_table.setMinimumHeight(210)
        cm_hdr = self._cross_metrics_table.horizontalHeader()
        cm_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3):
            cm_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        metrics_panel.body_layout.addWidget(self._cross_metrics_table)
        top_grid.addWidget(metrics_panel, 0, 0)

        cm_panel = GlassPanel(
            "External Confusion Matrix & Class Breakdown",
            badge_text="UNSEEN DATA",
            badge_variant="info",
        )
        self._cross_cm_table = GlassTable(0, 0)
        self._cross_cm_table.setMinimumHeight(105)
        cm_panel.body_layout.addWidget(self._cross_cm_table)

        self._cross_class_table = GlassTable(
            0, 5, headers=["Class", "Precision", "Recall", "F1-Score", "Support"]
        )
        self._cross_class_table.setMinimumHeight(100)
        cc_hdr = self._cross_class_table.horizontalHeader()
        cc_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3, 4):
            cc_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        cm_panel.body_layout.addWidget(self._cross_class_table)
        top_grid.addWidget(cm_panel, 0, 1)
        top_grid.setColumnStretch(0, 1)
        top_grid.setColumnStretch(1, 1)
        layout.addLayout(top_grid)

        # Distribution shift table + Leakage/Limitations audit
        bot_grid = QGridLayout()
        bot_grid.setSpacing(10)

        shift_panel = GlassPanel(
            "Top Feature Distribution Shifts (Source vs External)",
            badge_text="KS / Z-SHIFT",
            badge_variant="info",
        )
        self._cross_shift_table = GlassTable(
            0,
            5,
            headers=["Feature", "KS Stat", "Z-Shift", "Source Mean", "External Mean"],
        )
        self._cross_shift_table.setMinimumHeight(165)
        sh_hdr = self._cross_shift_table.horizontalHeader()
        sh_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3, 4):
            sh_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        shift_panel.body_layout.addWidget(self._cross_shift_table)
        bot_grid.addWidget(shift_panel, 0, 0)

        audit_panel = GlassPanel(
            "Leakage Audit, Preprocessing & Transfer Limitations",
            badge_text="AUDIT TRAIL",
            badge_variant="live",
        )
        self._cross_audit_viewer = QPlainTextEdit()
        self._cross_audit_viewer.setObjectName("DetailViewer")
        self._cross_audit_viewer.setReadOnly(True)
        self._cross_audit_viewer.setMinimumHeight(165)
        audit_panel.body_layout.addWidget(self._cross_audit_viewer)
        bot_grid.addWidget(audit_panel, 0, 1)
        bot_grid.setColumnStretch(0, 1)
        bot_grid.setColumnStretch(1, 1)
        layout.addLayout(bot_grid)
        return tab

    # ------------------------------------------------------------------
    # Tab 5: Phase 3.5 Generalization Analysis
    # ------------------------------------------------------------------

    def _build_generalization_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        ctrl_panel = GlassPanel(
            "ML Generalization Investigation (Phase 3.5)",
            badge_text="ROOT-CAUSE AUDIT",
            badge_variant="info",
        )
        form = QFormLayout()
        form.setSpacing(6)

        self._gen_ds_a_combo = QComboBox()
        form.addRow("Capture Dataset A:", self._gen_ds_a_combo)

        self._gen_ds_b_combo = QComboBox()
        form.addRow("Capture Dataset B:", self._gen_ds_b_combo)

        btn_row = QHBoxLayout()
        self._run_gen_btn = GlassButton(
            "Run Generalization Investigation", variant="primary", icon_name="models"
        )
        self._run_gen_btn.clicked.connect(self._on_run_gen_clicked)
        btn_row.addWidget(self._run_gen_btn)

        self._gen_report_combo = QComboBox()
        self._gen_report_combo.currentIndexChanged.connect(self._on_gen_report_selected)
        btn_row.addWidget(self._gen_report_combo, 1)
        form.addRow("Execute / Inspect:", btn_row)
        ctrl_panel.body_layout.addLayout(form)
        layout.addWidget(ctrl_panel)

        cand_panel = GlassPanel(
            "Baseline vs Updated Candidate Models (Failed Runs Preserved)",
            badge_text="IN-DOMAIN VS EXTERNAL",
            badge_variant="live",
        )
        self._gen_candidates_table = GlassTable(
            0,
            11,
            headers=[
                "Candidate Model",
                "Direction",
                "Features/Scaler",
                "In F1-M",
                "Ext Acc",
                "Ext Att Rec",
                "Ext Att FNR",
                "Ext Ben FPR",
                "Ext F1-M",
                "Ext PR-AUC",
                "Ext ROC-AUC",
            ],
        )
        self._gen_candidates_table.setMinimumHeight(210)
        c_hdr = self._gen_candidates_table.horizontalHeader()
        c_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 11):
            c_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        cand_panel.body_layout.addWidget(self._gen_candidates_table)
        layout.addWidget(cand_panel)

        mid_grid = QGridLayout()
        mid_grid.setSpacing(10)

        split_panel = GlassPanel(
            "Validation Strategy Comparison (Stratified vs Group vs Chronological)",
            badge_text="SPLIT AUDIT",
            badge_variant="info",
        )
        self._gen_splits_table = GlassTable(
            0,
            7,
            headers=[
                "Dataset",
                "Requested",
                "Applied",
                "Group Ov",
                "Test Pos",
                "Macro F1",
                "Att Recall",
            ],
        )
        self._gen_splits_table.setMinimumHeight(150)
        sp_hdr = self._gen_splits_table.horizontalHeader()
        sp_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 7):
            sp_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        split_panel.body_layout.addWidget(self._gen_splits_table)
        mid_grid.addWidget(split_panel, 0, 0)

        shift_panel = GlassPanel(
            "Dominant Feature Importance & Distribution Shift Indicators",
            badge_text="PORT / KS AUDIT",
            badge_variant="info",
        )
        self._gen_shift_table = GlassTable(
            0,
            5,
            headers=["Candidate", "Feature", "Importance", "Port Shortcut?", "KS Shift"],
        )
        self._gen_shift_table.setMinimumHeight(150)
        gs_hdr = self._gen_shift_table.horizontalHeader()
        gs_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 5):
            gs_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        shift_panel.body_layout.addWidget(self._gen_shift_table)
        mid_grid.addWidget(shift_panel, 0, 1)
        mid_grid.setColumnStretch(0, 1)
        mid_grid.setColumnStretch(1, 1)
        layout.addLayout(mid_grid)

        notes_panel = GlassPanel(
            "Probability Quantiles, Confusion Matrices & Scientific Findings",
            badge_text="GENERALIZATION REPORT",
            badge_variant="live",
        )
        self._gen_summary_viewer = QPlainTextEdit()
        self._gen_summary_viewer.setObjectName("DetailViewer")
        self._gen_summary_viewer.setReadOnly(True)
        self._gen_summary_viewer.setMinimumHeight(160)
        notes_panel.body_layout.addWidget(self._gen_summary_viewer)
        layout.addWidget(notes_panel)
        return tab

    # ------------------------------------------------------------------
    # Tab 6: Phase 9.1 Benchmark, Calibration & Statistical Drift
    # ------------------------------------------------------------------

    def _build_benchmark_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        ctrl_panel = GlassPanel(
            "Phase 9.1 Evaluation, Calibration & Statistical Drift Suite",
            badge_text="CONFIDENCE & DRIFT",
            badge_variant="info",
        )
        r1 = QHBoxLayout()
        r1.setSpacing(8)
        r1.addWidget(QLabel("Target Dataset:"))
        self._bench_ds_combo = QComboBox()
        r1.addWidget(self._bench_ds_combo, 2)

        r1.addWidget(QLabel("Model:"))
        self._bench_model_combo = QComboBox()
        r1.addWidget(self._bench_model_combo, 2)

        r1.addWidget(QLabel("Threshold:"))
        self._bench_thresh_spin = QDoubleSpinBox()
        self._bench_thresh_spin.setRange(0.0, 0.99)
        self._bench_thresh_spin.setSingleStep(0.05)
        self._bench_thresh_spin.setSpecialValueText("Saved Default")
        self._bench_thresh_spin.setValue(0.0)
        r1.addWidget(self._bench_thresh_spin)

        self._bench_cal_toggle = GlassToggle("Platt Calibrate (Holdout Slice)")
        r1.addWidget(self._bench_cal_toggle)
        ctrl_panel.body_layout.addLayout(r1)

        r2 = QHBoxLayout()
        r2.setSpacing(8)
        self._bench_single_btn = GlassButton(
            "Evaluate Selected Model", variant="primary", icon_name="models"
        )
        self._bench_single_btn.clicked.connect(lambda: self._start_benchmark(single=True))
        r2.addWidget(self._bench_single_btn)

        self._bench_all_btn = GlassButton(
            "Benchmark All Compatible Models", variant="secondary", icon_name="models"
        )
        self._bench_all_btn.clicked.connect(lambda: self._start_benchmark(single=False))
        r2.addWidget(self._bench_all_btn)
        r2.addStretch(1)
        ctrl_panel.body_layout.addLayout(r2)
        layout.addWidget(ctrl_panel)

        self._bench_table = GlassTable(
            0,
            10,
            headers=[
                "Model",
                "Dataset",
                "Threshold",
                "Calibrated?",
                "Accuracy",
                "F1 Macro",
                "ROC-AUC",
                "Brier / ECE",
                "FP / FN",
                "Drift Status (PSI)",
            ],
        )
        self._bench_table.setSortingEnabled(True)
        self._bench_table.setMinimumHeight(200)
        self._bench_table.itemSelectionChanged.connect(self._on_bench_selected)
        layout.addWidget(self._bench_table, 2)

        self._bench_detail_view = QPlainTextEdit()
        self._bench_detail_view.setReadOnly(True)
        self._bench_detail_view.setMinimumHeight(140)
        self._bench_detail_view.setPlainText(
            "Run a deep model evaluation or benchmark suite to inspect FP/FN drivers, "
            "reliability calibration, leakage checks, and KS/PSI feature drift."
        )
        layout.addWidget(self._bench_detail_view, 1)
        return tab

    # ------------------------------------------------------------------
    # Tab 7: Model Registry
    # ------------------------------------------------------------------

    def _build_registry_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        btn_row = QHBoxLayout()
        self._validate_btn = GlassButton(
            "Validate Selected Model", variant="primary", icon_name="check"
        )
        self._validate_btn.clicked.connect(self._on_validate_model_clicked)
        btn_row.addWidget(self._validate_btn)

        self._activate_btn = GlassButton(
            "Set Active Model", variant="secondary", icon_name="models"
        )
        self._activate_btn.clicked.connect(self._on_activate_model_clicked)
        btn_row.addWidget(self._activate_btn)

        self._promote_btn = GlassButton(
            "Promote to Production", variant="primary", icon_name="check"
        )
        self._promote_btn.clicked.connect(self._on_promote_model_clicked)
        btn_row.addWidget(self._promote_btn)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)

        self._registry_table = GlassTable(
            0,
            8,
            headers=["ID", "Name", "Version", "Type", "Schema", "Validation", "Active", "SHA-256"],
        )
        self._registry_table.setMinimumHeight(200)
        self._registry_table.itemSelectionChanged.connect(self._on_registry_model_selected)
        r_hdr = self._registry_table.horizontalHeader()
        for col in (0, 2, 3, 4, 5, 6):
            r_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        r_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        r_hdr.setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self._registry_table)

        self._registry_detail_viewer = QPlainTextEdit()
        self._registry_detail_viewer.setObjectName("DetailViewer")
        self._registry_detail_viewer.setReadOnly(True)
        self._registry_detail_viewer.setMinimumHeight(140)
        self._registry_detail_viewer.setPlainText(
            "Select a registered model above to inspect its artifact path, SHA-256 digest, "
            "target classes, and aegis.flow.v1 feature compatibility."
        )
        layout.addWidget(self._registry_detail_viewer)
        return tab

    # ------------------------------------------------------------------
    # Training Actions & Worker Wiring
    # ------------------------------------------------------------------

    def _on_algorithm_changed(self) -> None:
        algo = self._algorithm_combo.currentData()
        is_if = algo == "isolation_forest"
        self._contamination_spin.setEnabled(is_if)
        self._balanced_cb.setEnabled(not is_if)
        self._depth_spin.setEnabled(not is_if)

    def _on_start_training_clicked(self) -> None:
        idx = self._train_dataset_combo.currentIndex()
        if idx < 0 or idx >= len(self._dataset_ids):
            self._show_error("No imported CSV dataset is available. Import one in Network Monitor.")
            return
        import_id = self._dataset_ids[idx]
        algo = self._algorithm_combo.currentData()
        config = TrainingConfig(
            model_name=self._model_name_input.text().strip() or "aegis_flow_model",
            algorithm=algo,
            random_seed=self._seed_spin.value(),
            val_size=self._val_size_spin.value(),
            test_size=self._test_size_spin.value(),
            split_strategy=self._split_combo.currentText(),
            feature_set=self._feature_set_combo.currentData(),
            scaler_type=self._scaler_combo.currentData(),
            deduplicate_before_split=self._dedup_cb.isChecked(),
            scale_numeric=self._scale_cb.isChecked(),
            use_class_weight_balanced=self._balanced_cb.isChecked(),
            n_estimators=self._estimators_spin.value(),
            max_iter=self._estimators_spin.value(),
            max_depth=self._depth_spin.value(),
            contamination=self._contamination_spin.value(),
        )
        self.start_training(import_id, config)

    def start_training(self, import_id: int, config: TrainingConfig) -> None:
        """Launch ML training on a background QThread worker."""
        self._error_banner.setVisible(False)
        self._progress_bar.setValue(5)
        self._status_lbl.setText(f"Training {config.model_name} ({config.algorithm})...")
        self._start_train_btn.setEnabled(False)
        self._run_cross_btn.setEnabled(False)
        self._run_gen_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)

        worker = MLTrainingWorker(self._ml, import_id, config)
        self._active_worker = worker
        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_training_completed)
        worker.cancelled.connect(self._on_training_cancelled)
        worker.failed.connect(self._on_training_failed)
        self._workers.start_worker(worker)

    def _on_cancel_clicked(self) -> None:
        if self._active_worker is not None:
            self._active_worker.request_cancel()
            self._status_lbl.setText("Cancelling ML job safely...")
            self._cancel_btn.setEnabled(False)

    def _on_worker_progress(self, pct: int, message: str) -> None:
        self._progress_bar.setValue(pct)
        self._status_lbl.setText(message)

    def _on_training_completed(self, summary: dict) -> None:
        self._active_worker = None
        self._progress_bar.setValue(100)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText(
            f"Trained {summary['model_name']} {summary['model_version']} ({summary['algorithm']})."
        )
        self._train_output_viewer.setPlainText(json.dumps(summary, indent=2, default=str))
        self.reload_all_views()
        self.models_updated.emit()

    def _on_training_cancelled(self, reason: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText(f"Training cancelled: {reason}")
        self.reload_all_views()
        self.models_updated.emit()

    def _on_training_failed(self, error_msg: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._show_error(error_msg)
        if "only 1 class" in error_msg.lower() or "at least 2 distinct label classes" in error_msg:
            self._train_output_viewer.setPlainText(
                "SUPERVISED TRAINING BLOCKED — SINGLE-CLASS DATASET\n"
                "----------------------------------------------------\n"
                f"Reason: {error_msg}\n\n"
                "Next Steps:\n"
                "  1. For benign-only baseline datasets "
                "(e.g., Monday-WorkingHours.pcap_ISCX.csv),\n"
                "     set Algorithm to Isolation Forest (unsupervised anomaly detection), OR\n"
                "  2. Select a mixed benign + attack dataset capture (e.g., Friday Morning/DDoS)\n"
                "     for supervised binary/multiclass classification."
            )
        else:
            self._train_output_viewer.setPlainText(f"Training Failed:\n{error_msg}")
        self.reload_all_views()
        self.models_updated.emit()

    def _show_error(self, message: str) -> None:
        self._status_lbl.setText("ML operation reported an error.")
        self._error_banner.setText(f"ML Error: {message}")
        self._error_banner.setVisible(True)

    # ------------------------------------------------------------------
    # Cross-Dataset Evaluation Actions
    # ------------------------------------------------------------------

    def _on_cross_mode_changed(self) -> None:
        mode = self._cross_mode_combo.currentData()
        is_existing = mode == "evaluate_existing"
        self._cross_model_combo.setEnabled(is_existing)
        self._cross_source_combo.setEnabled(not is_existing)

    def _on_run_cross_eval_clicked(self) -> None:
        if self._active_worker is not None:
            return
        ext_idx = self._cross_external_combo.currentIndex()
        if ext_idx < 0 or ext_idx >= len(self._dataset_ids):
            self._show_error("Select an external evaluation dataset first.")
            return
        external_import_id = self._dataset_ids[ext_idx]
        mode = self._cross_mode_combo.currentData()
        exp_title = self._cross_exp_name_input.text().strip()

        if mode == "train_and_evaluate":
            src_idx = self._cross_source_combo.currentIndex()
            if src_idx < 0 or src_idx >= len(self._dataset_ids):
                self._show_error("Select a source training dataset first.")
                return
            source_import_id = self._dataset_ids[src_idx]
            if source_import_id == external_import_id:
                self._show_error("Source training and external evaluation datasets must differ.")
                return
            cfg = TrainingConfig(
                model_name=f"cross_eval_src{source_import_id}_binary_rf",
                algorithm="random_forest",
                n_estimators=40,
                max_depth=12,
                random_seed=self._seed_spin.value(),
                label_mapping_mode="binary_attack",
                strict_label_map=True,
            )
            self.start_cross_dataset_evaluation(
                mode="train_and_evaluate",
                external_import_id=external_import_id,
                source_import_id=source_import_id,
                experiment_name=exp_title,
                config=cfg,
            )
        else:
            m_idx = self._cross_model_combo.currentIndex()
            if m_idx < 0 or m_idx >= len(self._model_ids):
                self._show_error("Select a registered model to evaluate.")
                return
            self.start_cross_dataset_evaluation(
                mode="evaluate_existing",
                external_import_id=external_import_id,
                source_model_id=self._model_ids[m_idx],
                experiment_name=exp_title,
            )

    def start_cross_dataset_evaluation(
        self,
        *,
        mode: str,
        external_import_id: int,
        source_import_id: int | None = None,
        source_model_id: int | None = None,
        experiment_name: str = "",
        config: TrainingConfig | None = None,
    ) -> None:
        """Run cross-dataset evaluation on a background QThread worker."""
        self._error_banner.setVisible(False)
        self._progress_bar.setValue(5)
        self._status_lbl.setText("Running leakage-free cross-dataset evaluation...")
        self._start_train_btn.setEnabled(False)
        self._run_cross_btn.setEnabled(False)
        self._run_gen_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)

        worker = CrossDatasetEvaluationWorker(
            self._ml,
            mode=mode,
            external_import_id=external_import_id,
            source_import_id=source_import_id,
            source_model_id=source_model_id,
            experiment_name=experiment_name,
            config=config,
        )
        self._active_worker = worker
        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_cross_eval_completed)
        worker.cancelled.connect(self._on_cross_eval_cancelled)
        worker.failed.connect(self._on_cross_eval_failed)
        self._workers.start_worker(worker)

    def _on_cross_eval_completed(self, summary: dict) -> None:
        self._active_worker = None
        self._progress_bar.setValue(100)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        cm = summary.get("cross_metrics", {})
        self._status_lbl.setText(
            f"Cross-dataset audit complete ({summary.get('experiment_name')}): "
            f"F1={cm.get('f1_weighted')} | FPR={cm.get('benign_false_positive_rate')}"
        )
        self.reload_all_views()
        self.models_updated.emit()

    def _on_cross_eval_cancelled(self, reason: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText(f"Cross-dataset evaluation cancelled: {reason}")
        self.reload_all_views()

    def _on_cross_eval_failed(self, error_msg: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._show_error(error_msg)
        self.reload_all_views()

    # ------------------------------------------------------------------
    # Phase 3.5 Generalization Investigation Actions
    # ------------------------------------------------------------------

    def _on_run_gen_clicked(self) -> None:
        if self._active_worker is not None:
            return
        idx_a = self._gen_ds_a_combo.currentIndex()
        idx_b = self._gen_ds_b_combo.currentIndex()
        if (
            idx_a < 0
            or idx_a >= len(self._dataset_ids)
            or idx_b < 0
            or idx_b >= len(self._dataset_ids)
        ):
            self._show_error("Import and select two datasets for generalization analysis.")
            return
        id_a = self._dataset_ids[idx_a]
        id_b = self._dataset_ids[idx_b]
        if id_a == id_b:
            self._show_error("Dataset A and Dataset B must be distinct captures.")
            return
        self.start_generalization_investigation(
            dataset_a_import_id=id_a,
            dataset_b_import_id=id_b,
            random_seed=self._seed_spin.value(),
        )

    def start_generalization_investigation(
        self,
        *,
        dataset_a_import_id: int,
        dataset_b_import_id: int,
        random_seed: int = 42,
        fast_mode: bool = False,
    ) -> None:
        """Launch Phase 3.5 generalization & split audit on a background QThread."""
        self._error_banner.setVisible(False)
        self._progress_bar.setValue(4)
        self._status_lbl.setText("Running Phase 3.5 ML generalization investigation...")
        self._start_train_btn.setEnabled(False)
        self._run_cross_btn.setEnabled(False)
        self._run_gen_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)

        worker = GeneralizationAuditWorker(
            self._ml,
            dataset_a_import_id=dataset_a_import_id,
            dataset_b_import_id=dataset_b_import_id,
            random_seed=random_seed,
            fast_mode=fast_mode,
        )
        self._active_worker = worker
        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_gen_completed)
        worker.cancelled.connect(self._on_gen_cancelled)
        worker.failed.connect(self._on_gen_failed)
        self._workers.start_worker(worker)

    def _on_gen_completed(self, summary: dict) -> None:
        self._active_worker = None
        self._progress_bar.setValue(100)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText(
            f"Completed {summary.get('title')} "
            f"({len(summary.get('candidates', []))} candidate models benchmarked)."
        )
        self.reload_all_views()
        self.models_updated.emit()

    def _on_gen_cancelled(self, reason: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText(f"Generalization investigation cancelled: {reason}")
        self.reload_all_views()

    def _on_gen_failed(self, error_msg: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._start_train_btn.setEnabled(True)
        self._run_cross_btn.setEnabled(True)
        self._run_gen_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._show_error(error_msg)
        self.reload_all_views()

    # ------------------------------------------------------------------
    # Refresh & Evaluation Rendering
    # ------------------------------------------------------------------

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Refresh Model Laboratory views when navigated to."""
        _ = snapshot
        self.reload_all_views()

    def reload_all_views(self) -> None:
        """Reload datasets, experiments, models, evaluation metrics, and charts."""
        datasets = self._ml.list_available_datasets(limit=50)
        self._dataset_ids = [d.id for d in datasets]
        self._train_dataset_combo.clear()
        self._cross_source_combo.clear()
        self._cross_external_combo.clear()
        self._gen_ds_a_combo.clear()
        self._gen_ds_b_combo.clear()
        self._bench_ds_combo.clear()
        for d in datasets:
            label_txt = f"#{d.id} {d.file_name} ({d.dataset_key}, {d.total_rows} rows)"
            self._train_dataset_combo.addItem(label_txt)
            self._cross_source_combo.addItem(label_txt)
            self._cross_external_combo.addItem(label_txt)
            self._gen_ds_a_combo.addItem(label_txt)
            self._gen_ds_b_combo.addItem(label_txt)
            self._bench_ds_combo.addItem(label_txt, d.id)
        if len(datasets) >= 2:
            self._cross_external_combo.setCurrentIndex(1)
            self._gen_ds_b_combo.setCurrentIndex(1)
        if datasets:
            self._dataset_readiness_lbl.setText(
                f"{len(datasets)} imported dataset(s) available locally."
            )
        else:
            self._dataset_readiness_lbl.setText(
                "No CSV dataset imported yet — import CICIDS2017/UNSW-NB15 in Network Monitor."
            )

        models = self._ml.list_models(limit=50)
        self._bench_model_combo.clear()
        self._bench_model_ids = []
        for m in models:
            stage = getattr(m, "promotion_stage", "candidate")
            self._bench_model_combo.addItem(
                f"#{m.id} {m.model_name} {m.model_version} [{stage}]",
                m.id,
            )
            self._bench_model_ids.append(m.id)
        self._reload_benchmark_history()
        experiments = self._ml.list_experiments(limit=50)
        completed_exps = [e for e in experiments if e.status == "completed"]
        validated_models = [m for m in models if m.validation_status == "validated"]

        best_f1: float | None = None
        for m in validated_models:
            summary = json.loads(m.summary_metrics_json or "{}")
            val = summary.get("test_f1_weighted")
            if isinstance(val, (int, float)) and (best_f1 is None or float(val) > best_f1):
                best_f1 = float(val)

        self._metric_cards["models"].update_data(
            f"{len(validated_models)}",
            f"{len(models)} total registered",
            state="active" if validated_models else "planned",
            is_demo=False,
        )
        self._metric_cards["experiments"].update_data(
            f"{len(experiments)}",
            f"{len(completed_exps)} completed runs",
            state="active" if completed_exps else "planned",
            is_demo=False,
        )
        self._metric_cards["best_f1"].update_data(
            f"{best_f1:.4f}" if best_f1 is not None else "N/A",
            "Held-out test split" if best_f1 is not None else "No supervised runs yet",
            state="active" if best_f1 is not None else "planned",
            is_demo=False,
        )
        self._metric_cards["schema"].update_data(
            "aegis.flow.v1",
            "24 standardized features",
            state="active",
            is_demo=False,
        )

        # Overview table
        has_models = len(models) > 0
        self._overview_empty.setVisible(not has_models)
        self._overview_panel.setVisible(has_models)
        self._overview_table.setRowCount(len(models))
        for row, m in enumerate(models):
            s_metrics = json.loads(m.summary_metrics_json or "{}")
            if m.model_type == "anomaly_detection":
                metric_txt = f"anom_rate={s_metrics.get('test_anomaly_rate')}"
            else:
                metric_txt = (
                    f"F1={s_metrics.get('test_f1_weighted')} | Acc={s_metrics.get('test_accuracy')}"
                )
            self._overview_table.setItem(row, 0, QTableWidgetItem(m.model_name))
            self._overview_table.setItem(row, 1, QTableWidgetItem(m.model_version))
            self._overview_table.setItem(row, 2, QTableWidgetItem(m.model_type))
            self._overview_table.setItem(row, 3, QTableWidgetItem(m.algorithm))
            self._overview_table.setItem(row, 4, QTableWidgetItem(m.dataset_name))
            self._overview_table.setItem(row, 5, QTableWidgetItem(m.validation_status.upper()))
            self._overview_table.setItem(row, 6, QTableWidgetItem(metric_txt))

        # Evaluation experiment combo
        self._experiment_ids = [e.id for e in experiments]
        self._eval_exp_combo.blockSignals(True)
        self._eval_exp_combo.clear()
        for e in experiments:
            self._eval_exp_combo.addItem(
                f"#{e.id} {e.model_name} ({e.algorithm}) — {e.status.upper()}"
            )
        self._eval_exp_combo.blockSignals(False)
        if experiments:
            self._on_experiment_selected()
        self._refresh_comparison_chart(completed_exps)

        # Registry table
        self._model_ids = [m.id for m in models]
        self._registry_table.setRowCount(len(models))
        for row, m in enumerate(models):
            self._registry_table.setItem(row, 0, QTableWidgetItem(str(m.id)))
            self._registry_table.setItem(row, 1, QTableWidgetItem(m.model_name))
            self._registry_table.setItem(row, 2, QTableWidgetItem(m.model_version))
            self._registry_table.setItem(row, 3, QTableWidgetItem(m.model_type))
            self._registry_table.setItem(row, 4, QTableWidgetItem(m.schema_version))
            self._registry_table.setItem(row, 5, QTableWidgetItem(m.validation_status.upper()))
            self._registry_table.setItem(row, 6, QTableWidgetItem("YES" if m.is_active else "NO"))
            self._registry_table.setItem(row, 7, QTableWidgetItem(f"{m.artifact_sha256[:16]}..."))

        self._cross_model_combo.clear()
        for m in models:
            self._cross_model_combo.addItem(
                f"#{m.id} {m.model_name} {m.model_version} ({m.algorithm})"
            )

        cross_evals = self._ml.list_cross_dataset_evaluations(limit=50)
        self._cross_eval_ids = [ev.id for ev in cross_evals]
        self._cross_eval_combo.blockSignals(True)
        self._cross_eval_combo.clear()
        for ev in cross_evals:
            self._cross_eval_combo.addItem(f"#{ev.id} {ev.experiment_name} — {ev.status.upper()}")
        self._cross_eval_combo.blockSignals(False)
        if cross_evals:
            self._on_cross_eval_selected()
        else:
            self._cross_status_lbl.setText("Status: No cross-dataset audits run yet")

        gen_reports = self._ml.list_generalization_reports(limit=25)
        self._gen_report_ids = [rec.id for rec in gen_reports]
        self._gen_report_combo.blockSignals(True)
        self._gen_report_combo.clear()
        for rec in gen_reports:
            self._gen_report_combo.addItem(f"#{rec.id} {rec.title} — {rec.status.upper()}")
        self._gen_report_combo.blockSignals(False)
        if gen_reports:
            self._on_gen_report_selected()

    def _on_gen_report_selected(self) -> None:
        idx = self._gen_report_combo.currentIndex()
        if idx < 0 or idx >= len(self._gen_report_ids):
            return
        rec = self._ml.get_generalization_report(self._gen_report_ids[idx])
        if rec is None:
            return
        report = json.loads(rec.report_json or "{}")

        candidates = report.get("candidates", [])
        self._gen_candidates_table.setRowCount(len(candidates))
        for r_i, c in enumerate(candidates):
            dir_short = str(c.get("direction", "")).split(" ", 1)[0]
            self._gen_candidates_table.setItem(r_i, 0, QTableWidgetItem(str(c.get("label"))))
            self._gen_candidates_table.setItem(r_i, 1, QTableWidgetItem(dir_short))
            self._gen_candidates_table.setItem(
                r_i, 2, QTableWidgetItem(f"{c.get('feature_set')}/{c.get('scaler_type')}")
            )
            self._gen_candidates_table.setItem(
                r_i, 3, QTableWidgetItem(str(c.get("in_domain_f1_macro")))
            )
            self._gen_candidates_table.setItem(r_i, 4, QTableWidgetItem(str(c.get("ext_accuracy"))))
            self._gen_candidates_table.setItem(
                r_i, 5, QTableWidgetItem(str(c.get("ext_attack_recall")))
            )
            self._gen_candidates_table.setItem(
                r_i, 6, QTableWidgetItem(str(c.get("ext_attack_fnr")))
            )
            self._gen_candidates_table.setItem(
                r_i, 7, QTableWidgetItem(str(c.get("ext_benign_fpr")))
            )
            self._gen_candidates_table.setItem(r_i, 8, QTableWidgetItem(str(c.get("ext_f1_macro"))))
            self._gen_candidates_table.setItem(r_i, 9, QTableWidgetItem(str(c.get("ext_pr_auc"))))
            self._gen_candidates_table.setItem(r_i, 10, QTableWidgetItem(str(c.get("ext_roc_auc"))))

        splits = report.get("split_strategy_audits", [])
        self._gen_splits_table.setRowCount(len(splits))
        for r_i, sp in enumerate(splits):
            self._gen_splits_table.setItem(r_i, 0, QTableWidgetItem(str(sp.get("dataset_name"))))
            self._gen_splits_table.setItem(
                r_i, 1, QTableWidgetItem(str(sp.get("requested_strategy")))
            )
            self._gen_splits_table.setItem(
                r_i, 2, QTableWidgetItem(str(sp.get("applied_strategy")))
            )
            self._gen_splits_table.setItem(
                r_i, 3, QTableWidgetItem(str(sp.get("group_overlap_count")))
            )
            self._gen_splits_table.setItem(
                r_i, 4, QTableWidgetItem(str(sp.get("test_attack_count")))
            )
            self._gen_splits_table.setItem(r_i, 5, QTableWidgetItem(str(sp.get("f1_macro"))))
            self._gen_splits_table.setItem(r_i, 6, QTableWidgetItem(str(sp.get("attack_recall"))))

        shift_rows: list[tuple[str, dict]] = []
        for c in candidates:
            diag = c.get("probability_diagnostics", {})
            dom = diag.get("dominant_features", [])
            for d_item in dom[:3]:
                dir_short = str(c.get("direction"))[:6]
                shift_rows.append((f"{c.get('candidate_id')} ({dir_short})", d_item))
        self._gen_shift_table.setRowCount(len(shift_rows))
        for r_i, (cname, item) in enumerate(shift_rows):
            self._gen_shift_table.setItem(r_i, 0, QTableWidgetItem(cname))
            self._gen_shift_table.setItem(r_i, 1, QTableWidgetItem(str(item.get("feature"))))
            self._gen_shift_table.setItem(r_i, 2, QTableWidgetItem(str(item.get("importance"))))
            self._gen_shift_table.setItem(
                r_i, 3, QTableWidgetItem("YES" if item.get("is_port_identifier") else "NO")
            )
            self._gen_shift_table.setItem(r_i, 4, QTableWidgetItem(str(item.get("ks_shift"))))

        lines = [
            f"Report: {rec.title}",
            f"Leakage Guarantees: {report.get('leakage_guarantees')}",
            "--- Probability Quantiles & Confusion Matrices ---",
        ]
        for c in candidates:
            diag = c.get("probability_diagnostics", {})
            qs = diag.get("score_quantiles", {})
            cm = c.get("confusion_matrix", {}).get("matrix")
            lines.append(
                f"* {c.get('candidate_id')} [{str(c.get('direction'))[:6]}]: "
                f"th={c.get('decision_threshold')} | "
                f"port_share={diag.get('port_importance_share')} "
                f"| CM={cm} | BENIGN_q={qs.get('BENIGN')} | ATTACK_q={qs.get('ATTACK')}"
            )
        lines.append("--- Scientific Findings & Known Limitations ---")
        for f_txt in report.get("findings_and_limitations", []):
            lines.append(f"- {f_txt}")
        self._gen_summary_viewer.setPlainText("\n".join(lines))

    def _on_cross_eval_selected(self) -> None:
        idx = self._cross_eval_combo.currentIndex()
        if idx < 0 or idx >= len(self._cross_eval_ids):
            return
        ev = self._ml.get_cross_dataset_evaluation(self._cross_eval_ids[idx])
        if ev is None:
            return

        self._cross_status_lbl.setText(
            f"Status: {ev.status.upper()}  |  Model: {ev.model_name} {ev.model_version}  |  "
            f"Threshold: {ev.decision_threshold}"
        )
        in_m = json.loads(ev.in_domain_metrics_json or "{}")
        cr_m = json.loads(ev.cross_metrics_json or "{}")
        delta = json.loads(ev.performance_delta_json or "{}")
        cm_data = json.loads(ev.confusion_matrix_json or "{}")
        shift = json.loads(ev.distribution_shift_json or "{}")
        leak = json.loads(ev.leakage_audit_json or "{}")
        prep = json.loads(ev.preprocessing_audit_json or "{}")
        lbl_map = json.loads(ev.label_mapping_json or "{}")
        limitations = json.loads(ev.limitations_json or "[]")

        rows = (
            ("sample_count", "Sample Count", None),
            ("accuracy", "Accuracy", "accuracy_delta"),
            ("precision_weighted", "Precision (Weighted)", "precision_weighted_delta"),
            ("recall_weighted", "Recall (Weighted)", "recall_weighted_delta"),
            ("f1_weighted", "F1-Score (Weighted)", "f1_weighted_delta"),
            ("f1_macro", "F1-Score (Macro)", "f1_macro_delta"),
            ("roc_auc", "ROC-AUC", "roc_auc_delta"),
            ("pr_auc", "PR-AUC", "pr_auc_delta"),
            ("benign_false_positive_rate", "BENIGN False Positive Rate", None),
            ("attack_false_negative_rate", "ATTACK False Negative Rate", None),
        )
        self._cross_metrics_table.setRowCount(len(rows) + 2)
        for r_i, (k, label, d_key) in enumerate(rows):
            self._cross_metrics_table.setItem(r_i, 0, QTableWidgetItem(label))
            self._cross_metrics_table.setItem(r_i, 1, QTableWidgetItem(str(in_m.get(k, "—"))))
            self._cross_metrics_table.setItem(r_i, 2, QTableWidgetItem(str(cr_m.get(k, "—"))))
            d_val = delta.get(d_key, "—") if d_key else "—"
            self._cross_metrics_table.setItem(r_i, 3, QTableWidgetItem(str(d_val)))
        self._cross_metrics_table.setItem(len(rows), 0, QTableWidgetItem("Training Time (s)"))
        self._cross_metrics_table.setItem(
            len(rows), 1, QTableWidgetItem(str(ev.train_duration_sec or "—"))
        )
        self._cross_metrics_table.setItem(len(rows), 2, QTableWidgetItem("0 (frozen)"))
        self._cross_metrics_table.setItem(len(rows), 3, QTableWidgetItem("—"))
        self._cross_metrics_table.setItem(len(rows) + 1, 0, QTableWidgetItem("Evaluation Time (s)"))
        self._cross_metrics_table.setItem(len(rows) + 1, 1, QTableWidgetItem("—"))
        self._cross_metrics_table.setItem(
            len(rows) + 1, 2, QTableWidgetItem(str(ev.eval_duration_sec or "—"))
        )
        self._cross_metrics_table.setItem(len(rows) + 1, 3, QTableWidgetItem("—"))

        if cm_data and cm_data.get("matrix"):
            lbls = cm_data["labels"]
            mat = cm_data["matrix"]
            self._cross_cm_table.setRowCount(len(lbls))
            self._cross_cm_table.setColumnCount(len(lbls))
            self._cross_cm_table.setHorizontalHeaderLabels([f"Pred:{x}" for x in lbls])
            self._cross_cm_table.setVerticalHeaderLabels([f"True:{x}" for x in lbls])
            for r_i, rv in enumerate(mat):
                for c_i, val in enumerate(rv):
                    self._cross_cm_table.setItem(r_i, c_i, QTableWidgetItem(str(val)))
        else:
            self._cross_cm_table.setRowCount(0)
            self._cross_cm_table.setColumnCount(0)

        per_cls = cr_m.get("per_class", {})
        self._cross_class_table.setRowCount(len(per_cls))
        for r_i, (c_name, st) in enumerate(per_cls.items()):
            self._cross_class_table.setItem(r_i, 0, QTableWidgetItem(c_name))
            self._cross_class_table.setItem(r_i, 1, QTableWidgetItem(str(st["precision"])))
            self._cross_class_table.setItem(r_i, 2, QTableWidgetItem(str(st["recall"])))
            self._cross_class_table.setItem(r_i, 3, QTableWidgetItem(str(st["f1_score"])))
            self._cross_class_table.setItem(r_i, 4, QTableWidgetItem(str(st["support"])))

        top_shifted = shift.get("top_shifted_features", [])
        self._cross_shift_table.setRowCount(len(top_shifted))
        for r_i, item in enumerate(top_shifted):
            self._cross_shift_table.setItem(r_i, 0, QTableWidgetItem(str(item["feature"])))
            self._cross_shift_table.setItem(r_i, 1, QTableWidgetItem(str(item["ks_statistic"])))
            self._cross_shift_table.setItem(
                r_i, 2, QTableWidgetItem(str(item["standardized_mean_shift"]))
            )
            self._cross_shift_table.setItem(r_i, 3, QTableWidgetItem(str(item["source_mean"])))
            self._cross_shift_table.setItem(r_i, 4, QTableWidgetItem(str(item["external_mean"])))

        audit_lines = [
            f"Source Dataset: {ev.source_dataset_name}",
            f"External Dataset: {ev.external_dataset_name}",
            f"Model: {ev.model_name} {ev.model_version}  |  Schema: {ev.schema_version}",
            f"Label Mapping: {lbl_map.get('spec')}  |  "
            f"Model Projection: {lbl_map.get('model_projection')}",
            "--- Distribution Shift Summary ---",
            f"Source Class Props: {shift.get('source_class_proportions')}  |  "
            f"External Class Props: {shift.get('external_class_proportions')}",
            f"Attack Rate Shift: {shift.get('attack_rate_shift')}  |  "
            f"Source Proto: {shift.get('source_protocol_distribution')}  |  "
            f"External Proto: {shift.get('external_protocol_distribution')}",
            "--- Zero-Leakage & Preprocessing Audit ---",
            f"Fit Scope: {leak.get('fit_scope')}  |  External Refit: {leak.get('external_refit')}  "
            f"|  External Threshold Tuned: {leak.get('threshold_tuned_on_external')}",
            f"Saved Threshold Preserved: {leak.get('saved_decision_threshold_preserved')}  |  "
            f"Feature Order Verified: {leak.get('feature_order_verified')}",
            f"External Exact Duplicates: {leak.get('external_exact_duplicates')}  |  "
            f"Cross-Dataset Overlap Rows: {leak.get('cross_dataset_feature_overlap_rows')}  |  "
            f"Endpoint Overlap: {leak.get('cross_dataset_endpoint_group_overlap')}",
            f"Unavailable External Features: {leak.get('unavailable_external_features')}",
            f"External Rows: original={prep.get('original_rows')}, "
            f"retained={prep.get('rows_retained')}, rejected={prep.get('rows_rejected')} "
            f"(orig_labels={prep.get('original_class_distribution')})",
            "--- Transfer Limitations ---",
            *[f"- {lim}" for lim in limitations],
        ]
        if ev.error_message:
            audit_lines.append(f"Error: {ev.error_message}")
        self._cross_audit_viewer.setPlainText("\n".join(audit_lines))

    def _on_experiment_selected(self) -> None:
        idx = self._eval_exp_combo.currentIndex()
        if idx < 0 or idx >= len(self._experiment_ids):
            return
        exp = self._ml.get_experiment(self._experiment_ids[idx])
        if exp is None:
            return

        tr = json.loads(exp.train_metrics_json or "{}")
        va = json.loads(exp.val_metrics_json or "{}")
        te = json.loads(exp.test_metrics_json or "{}")
        audit = json.loads(exp.leakage_audit_json or "{}")
        prep_cfg = json.loads(exp.preprocessing_config_json or "{}")
        prep_audit = prep_cfg.get("preprocessing_audit", {})
        fi = json.loads(exp.feature_importance_json or "[]")

        metric_keys = (
            ("sample_count", "Sample Count"),
            ("accuracy", "Accuracy"),
            ("precision_weighted", "Precision (Weighted)"),
            ("recall_weighted", "Recall (Weighted)"),
            ("f1_weighted", "F1-Score (Weighted)"),
            ("f1_macro", "F1-Score (Macro)"),
            ("roc_auc", "ROC-AUC"),
            ("pr_auc", "PR-AUC"),
            ("anomaly_rate", "Anomaly Rate"),
            ("score_mean", "Anomaly Score Mean"),
        )
        visible_keys = [(k, lbl) for k, lbl in metric_keys if k in tr or k in va or k in te]
        self._split_metrics_table.setRowCount(len(visible_keys))
        for r, (k, lbl) in enumerate(visible_keys):
            self._split_metrics_table.setItem(r, 0, QTableWidgetItem(lbl))
            self._split_metrics_table.setItem(r, 1, QTableWidgetItem(str(tr.get(k, "—"))))
            self._split_metrics_table.setItem(r, 2, QTableWidgetItem(str(va.get(k, "—"))))
            self._split_metrics_table.setItem(r, 3, QTableWidgetItem(str(te.get(k, "—"))))

        # Confusion Matrix
        cm_data = te.get("confusion_matrix")
        if cm_data and cm_data.get("matrix"):
            labels = cm_data["labels"]
            matrix = cm_data["matrix"]
            self._cm_table.setRowCount(len(labels))
            self._cm_table.setColumnCount(len(labels))
            self._cm_table.setHorizontalHeaderLabels([f"Pred:{x}" for x in labels])
            self._cm_table.setVerticalHeaderLabels([f"True:{x}" for x in labels])
            for r_i, row_vals in enumerate(matrix):
                for c_i, val in enumerate(row_vals):
                    self._cm_table.setItem(r_i, c_i, QTableWidgetItem(str(val)))
        else:
            self._cm_table.setRowCount(0)
            self._cm_table.setColumnCount(0)

        # Class report
        per_class = te.get("per_class", {})
        self._class_report_table.setRowCount(len(per_class))
        for r_i, (cls_name, stats) in enumerate(per_class.items()):
            self._class_report_table.setItem(r_i, 0, QTableWidgetItem(cls_name))
            self._class_report_table.setItem(r_i, 1, QTableWidgetItem(str(stats["precision"])))
            self._class_report_table.setItem(r_i, 2, QTableWidgetItem(str(stats["recall"])))
            self._class_report_table.setItem(r_i, 3, QTableWidgetItem(str(stats["f1_score"])))
            self._class_report_table.setItem(r_i, 4, QTableWidgetItem(str(stats["support"])))

        # Leakage audit viewer
        audit_lines = [
            f"Experiment UID: {exp.experiment_uid}  |  Status: {exp.status}",
            f"Algorithm: {exp.algorithm} ({exp.model_type})  |  Seed: {exp.random_seed}",
            f"Train Time: {exp.train_duration_sec}s  |  Eval Time: {exp.eval_duration_sec}s",
            f"Decision Threshold: {exp.decision_threshold}  |  "
            f"AUC Note: {te.get('auc_note', 'N/A')}",
            f"Class Distribution: {exp.class_distribution_json}",
            f"Split Applied: {audit.get('applied_strategy')} "
            f"(train={audit.get('train_rows')}, val={audit.get('val_rows')}, "
            f"test={audit.get('test_rows')})",
            f"Duplicates Removed Before Split: {audit.get('duplicates_removed_before_split')}  |  "
            f"Cross-Split Overlap (tr-te): {audit.get('cross_split_feature_overlap_train_test')}",
            f"Notes: {audit.get('notes', [])}",
        ]
        if prep_audit:
            audit_lines.extend(
                [
                    "--- Preprocessing Audit ---",
                    f"Schema Version: {prep_audit.get('schema_version')}  |  "
                    f"Final Feature Count: {prep_audit.get('final_feature_count')}",
                    f"Rows: original={prep_audit.get('original_rows')}, "
                    f"retained={prep_audit.get('rows_retained')}, "
                    f"rejected={prep_audit.get('rows_rejected')} "
                    f"(zero-duration={prep_audit.get('zero_duration_flows')})",
                    f"Valid Labels: {prep_audit.get('valid_label_count')}  |  "
                    f"Class Dist: {prep_audit.get('class_distribution')}",
                    f"Missing/Feature: {prep_audit.get('missing_values_per_feature')}",
                    f"Infinite/Feature: {prep_audit.get('infinite_values_per_feature')}",
                    f"Invalid/Negative Sentinel/Feature: "
                    f"{prep_audit.get('invalid_values_per_feature')}",
                ]
            )
            if prep_audit.get("rejection_reasons"):
                audit_lines.append(f"Rejection Sample: {prep_audit.get('rejection_reasons')}")
        if exp.error_message:
            audit_lines.append(f"Error: {exp.error_message}")
        self._eval_audit_viewer.setPlainText("\n".join(audit_lines))

        # Feature importance chart
        self._fi_plot.clear()
        if fi:
            top_fi = fi[:8]
            xs = list(range(len(top_fi)))
            heights = [float(item["importance"]) for item in top_fi]
            self._fi_plot.addItem(
                pg.BarGraphItem(x=xs, height=heights, width=0.55, brush=COLORS["accent_emerald"])
            )
            self._fi_plot.getAxis("bottom").setTicks(
                [[(i, item["feature"][:10]) for i, item in enumerate(top_fi)]]
            )

    def _refresh_comparison_chart(self, completed_exps: list) -> None:
        self._cmp_plot.clear()
        if not completed_exps:
            return
        subset = completed_exps[:8]
        xs = list(range(len(subset)))
        vals: list[float] = []
        ticks: list[tuple[int, str]] = []
        for idx, exp in enumerate(subset):
            te = json.loads(exp.test_metrics_json or "{}")
            score = te.get("f1_weighted")
            if score is None:
                score = te.get("roc_auc") or 0.0
            vals.append(float(score))
            ticks.append((idx, f"#{exp.id} {exp.algorithm[:6]}"))
        self._cmp_plot.addItem(
            pg.BarGraphItem(x=xs, height=vals, width=0.5, brush=COLORS["accent_blue"])
        )
        self._cmp_plot.getAxis("bottom").setTicks([ticks])

    def _on_registry_model_selected(self) -> None:
        rows = self._registry_table.selectionModel().selectedRows()
        if not rows:
            return
        r_idx = rows[0].row()
        if not (0 <= r_idx < len(self._model_ids)):
            return
        models = self._ml.list_models(limit=50)
        model = next((m for m in models if m.id == self._model_ids[r_idx]), None)
        if model is None:
            return
        lines = [
            f"Model: {model.model_name} {model.model_version} ({model.algorithm})",
            f"Type: {model.model_type}  |  Schema: {model.schema_version}",
            f"Validation Status: {model.validation_status}  |  Active: {model.is_active}",
            f"Artifact Path: {model.artifact_path}",
            f"Metadata Path: {model.metadata_path}",
            f"SHA-256: {model.artifact_sha256}",
            f"Target Classes: {model.target_classes_json}",
            f"Feature Columns: {model.feature_columns_json}",
            f"Summary Metrics: {model.summary_metrics_json}",
        ]
        self._registry_detail_viewer.setPlainText("\n".join(lines))

    def _on_validate_model_clicked(self) -> None:
        rows = self._registry_table.selectionModel().selectedRows()
        if not rows:
            return
        model_id = self._model_ids[rows[0].row()]
        try:
            info = self._ml.validate_registered_model(model_id)
            self._status_lbl.setText(
                f"Validated {info['model_name']} {info['model_version']} "
                f"({info['schema_version']})."
            )
            self._error_banner.setVisible(False)
        except Exception as exc:
            self._show_error(str(exc))
        self.reload_all_views()

    def _on_activate_model_clicked(self) -> None:
        rows = self._registry_table.selectionModel().selectedRows()
        if not rows:
            return
        model_id = self._model_ids[rows[0].row()]
        try:
            info = self._ml.set_active_model(model_id)
            self._status_lbl.setText(f"Activated {info['model_name']} {info['model_version']}.")
            self._error_banner.setVisible(False)
            self.models_updated.emit()
        except Exception as exc:
            self._show_error(str(exc))
        self.reload_all_views()

    def _on_promote_model_clicked(self) -> None:
        rows = self._registry_table.selectionModel().selectedRows()
        if not rows:
            return
        model_id = self._model_ids[rows[0].row()]
        try:
            info = self._ml.promote_model(model_id, stage="production", set_active=True)
            self._status_lbl.setText(
                f"Promoted {info['model_name']} {info['model_version']} to 'production' cleanly."
            )
            self._error_banner.setVisible(False)
            self.models_updated.emit()
        except Exception as exc:
            self._show_error(str(exc))
        self.reload_all_views()

    def _start_benchmark(self, *, single: bool) -> None:
        if self._active_worker is not None:
            return
        ds_id = self._bench_ds_combo.currentData()
        if ds_id is None:
            self._show_error("Import a labeled CSV dataset first before running benchmarks.")
            return
        model_id = self._bench_model_combo.currentData() if single else None
        if single and model_id is None:
            self._show_error("Select a trained model to evaluate.")
            return
        thresh_val = float(self._bench_thresh_spin.value())
        custom_thresh = thresh_val if thresh_val > 0.0 else None

        self._error_banner.setVisible(False)
        self._progress_bar.setValue(4)
        self._status_lbl.setText("Running Phase 9.1 ML evaluation, calibration & drift audit...")
        self._bench_single_btn.setEnabled(False)
        self._bench_all_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)

        worker = ModelBenchmarkWorker(
            self._ml,
            dataset_import_id=int(ds_id),
            model_id=int(model_id) if model_id is not None else None,
            custom_threshold=custom_thresh,
            apply_platt_calibration=self._bench_cal_toggle.isChecked(),
        )
        self._active_worker = worker
        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_benchmark_completed)
        worker.cancelled.connect(self._on_benchmark_cancelled)
        worker.failed.connect(self._on_benchmark_failed)
        self._workers.start_worker(worker)

    def _on_benchmark_completed(self, summary: dict) -> None:
        self._active_worker = None
        self._progress_bar.setValue(100)
        self._bench_single_btn.setEnabled(True)
        self._bench_all_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        if "benchmarks" in summary:
            self._status_lbl.setText(
                f"Benchmark complete: evaluated {summary.get('evaluated_count', 0)} model(s)."
            )
        else:
            self._status_lbl.setText(
                f"Evaluation complete: {summary.get('model_name')} "
                f"F1={((summary.get('metrics') or {}).get('f1_macro'))}"
            )
        self.reload_all_views()
        self.models_updated.emit()

    def _on_benchmark_cancelled(self, reason: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._bench_single_btn.setEnabled(True)
        self._bench_all_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText(f"Benchmark cancelled: {reason}")
        self.reload_all_views()

    def _on_benchmark_failed(self, err: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._bench_single_btn.setEnabled(True)
        self._bench_all_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._show_error(err)
        self.reload_all_views()

    def _reload_benchmark_history(self) -> None:
        reports = self._ml.list_evaluation_reports(limit=40)
        self._bench_reports = reports
        self._bench_table.setSortingEnabled(False)
        self._bench_table.setRowCount(len(reports))
        for idx, r in enumerate(reports):
            fp_fn = json.loads(r.fp_fn_analysis_json or "{}")
            cal_txt = r.calibration_method if r.calibrated_used else f"no ({r.calibration_method})"
            brier_ece = (
                f"{r.brier_score} / {r.ece_score}" if r.brier_score is not None else "uncalibrated"
            )
            fp_cnt = fp_fn.get("false_positives", 0)
            fn_cnt = fp_fn.get("false_negatives", 0)
            fp_fn_txt = f"FP={fp_cnt} · FN={fn_cnt}"
            psi_txt = (
                f"{r.drift_status} ({r.drift_psi})" if r.drift_psi is not None else r.drift_status
            )
            vals = [
                f"{r.model_name} {r.model_version}",
                r.dataset_name,
                str(r.decision_threshold if r.decision_threshold is not None else "—"),
                cal_txt,
                str(r.accuracy if r.accuracy is not None else "—"),
                str(r.f1_macro if r.f1_macro is not None else "—"),
                str(r.roc_auc if r.roc_auc is not None else "N/A"),
                brier_ece,
                fp_fn_txt,
                psi_txt,
            ]
            for c_idx, txt in enumerate(vals):
                item = QTableWidgetItem(txt)
                if c_idx == 0:
                    item.setData(Qt.ItemDataRole.UserRole, r.id)
                self._bench_table.setItem(idx, c_idx, item)
        self._bench_table.setSortingEnabled(True)

    def _on_bench_selected(self) -> None:
        sel = self._bench_table.selectedItems()
        if not sel:
            return
        row_idx = sel[0].row()
        id_item = self._bench_table.item(row_idx, 0)
        rep_id = id_item.data(Qt.ItemDataRole.UserRole) if id_item else None
        rep = next((r for r in getattr(self, "_bench_reports", []) if r.id == rep_id), None)
        if rep is None:
            return
        metrics = json.loads(rep.metrics_json or "{}")
        fp_fn = json.loads(rep.fp_fn_analysis_json or "{}")
        drift = json.loads(rep.drift_details_json or "{}")
        fpr = fp_fn.get("false_positive_rate")
        fnr = fp_fn.get("false_negative_rate")
        cal_note = metrics.get("calibration_note", "")
        shifts_txt = json.dumps((drift.get("feature_shifts") or [])[:5])
        samples_txt = json.dumps((metrics.get("score_samples") or [])[:3], indent=2)
        lines = [
            f"Evaluation UID: {rep.evaluation_uid}  |  Model: {rep.model_name} {rep.model_version}",
            f"Dataset: {rep.dataset_name} ({rep.sample_count:,} samples)  |  "
            f"Imbalance: {rep.imbalance_ratio}x",
            f"Leakage Check Passed: {rep.leakage_passed}  |  Calibration Note: {cal_note}",
            f"False Positives: {fp_fn.get('false_positives')} (FPR={fpr})  |  "
            f"False Negatives: {fp_fn.get('false_negatives')} (FNR={fnr})",
            f"Confusion Matrix: {json.dumps(metrics.get('confusion_matrix', {}))}",
            f"Drift Status: {drift.get('drift_status')} — {drift.get('note', '')}",
            f"Top Feature Shifts: {shifts_txt}",
            f"Sample Score Explanations: {samples_txt}",
        ]
        self._bench_detail_view.setPlainText("\n".join(lines))
