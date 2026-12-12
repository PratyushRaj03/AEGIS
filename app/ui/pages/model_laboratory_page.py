"""Model Laboratory workstation page for ML training, evaluation, and model registry."""

from __future__ import annotations

import json

import pyqtgraph as pg
from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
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
    QSizePolicy,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.ml.trainer import SUPPORTED_ALGORITHMS, TrainingConfig
from app.services.ml_service import MLService
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.metric_card import MetricCard
from app.ui.components.section_panel import SectionPanel
from app.ui.components.status_badge import StatusBadge
from app.ui.pages.base_page import BasePage
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS
from app.workers.ingestion_workers import WorkerCoordinator
from app.workers.ml_workers import MLTrainingWorker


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
        self._active_worker: MLTrainingWorker | None = None
        self._metric_cards: dict[str, MetricCard] = {}
        self._dataset_ids: list[int] = []
        self._experiment_ids: list[int] = []
        self._model_ids: list[int] = []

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
        row1.addWidget(StatusBadge("SCHEMA: aegis.flow.v1", "info"))

        self._dataset_readiness_lbl = QLabel("Checking imported datasets...")
        self._dataset_readiness_lbl.setObjectName("MutedText")
        self._dataset_readiness_lbl.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        row1.addWidget(self._dataset_readiness_lbl, 1)

        self._cancel_btn = QPushButton("Cancel Training")
        self._cancel_btn.setObjectName("ActionButton")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)
        row1.addWidget(self._cancel_btn)

        refresh_btn = QPushButton(" Refresh")
        refresh_btn.setObjectName("ActionButton")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.setIcon(render_svg_icon("refresh", COLORS["text_primary"], size=14))
        refresh_btn.setIconSize(QSize(14, 14))
        refresh_btn.clicked.connect(self.reload_all_views)
        row1.addWidget(refresh_btn)
        outer.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self._status_lbl = QLabel("Ready. Train Scikit-learn classifiers or Isolation Forest.")
        self._status_lbl.setObjectName("MutedText")
        self._status_lbl.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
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
            card = MetricCard(title, val, detail, state="planned", is_demo=is_demo)
            self._metric_cards[key] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)

        self._root_layout.addLayout(grid)

    def _build_tabs(self) -> None:
        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_overview_tab(), "Model Overview")
        self._tabs.addTab(self._build_training_tab(), "Training Workspace")
        self._tabs.addTab(self._build_evaluation_tab(), "Evaluation Workspace")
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

        self._overview_panel = SectionPanel(
            "Model Portfolio & Latest Held-Out Performance",
            badge_text="LIVE REGISTRY",
            badge_variant="live",
        )
        self._overview_table = QTableWidget(0, 7)
        self._overview_table.setHorizontalHeaderLabels(
            ["Model Name", "Version", "Type", "Algorithm", "Dataset", "Status", "Test Metric"]
        )
        self._overview_table.verticalHeader().setVisible(False)
        self._overview_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._overview_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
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

        cfg_panel = SectionPanel(
            "Experiment & Training Configuration",
            badge_text="LEAKAGE-SAFE",
            badge_variant="info",
        )
        form = QFormLayout()
        form.setSpacing(8)

        self._train_dataset_combo = QComboBox()
        form.addRow("Imported Dataset:", self._train_dataset_combo)

        self._model_name_input = QLineEdit("aegis_flow_classifier")
        form.addRow("Model Name:", self._model_name_input)

        self._algorithm_combo = QComboBox()
        for key, meta in SUPPORTED_ALGORITHMS.items():
            self._algorithm_combo.addItem(f"{meta['label']} ({key})", key)
        self._algorithm_combo.currentIndexChanged.connect(self._on_algorithm_changed)
        form.addRow("Algorithm:", self._algorithm_combo)

        self._split_combo = QComboBox()
        self._split_combo.addItems(["auto", "group_stratified", "stratified", "time_ordered"])
        form.addRow("Split Strategy:", self._split_combo)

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

        self._balanced_cb = QCheckBox("Use class_weight='balanced' (supervised)")
        self._balanced_cb.setChecked(True)
        form.addRow("Imbalance Handling:", self._balanced_cb)

        self._dedup_cb = QCheckBox("Deduplicate feature vectors before splitting")
        self._dedup_cb.setChecked(True)
        form.addRow("Leakage Prevention:", self._dedup_cb)

        self._scale_cb = QCheckBox("Apply StandardScaler (fit on X_train only)")
        self._scale_cb.setChecked(False)
        form.addRow("Scaling:", self._scale_cb)

        cfg_panel.body_layout.addLayout(form)

        btn_row = QHBoxLayout()
        self._start_train_btn = QPushButton("Start Training Job")
        self._start_train_btn.setObjectName("ActionButton")
        self._start_train_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._start_train_btn.clicked.connect(self._on_start_training_clicked)
        btn_row.addWidget(self._start_train_btn)
        btn_row.addStretch(1)
        cfg_panel.body_layout.addLayout(btn_row)

        layout.addWidget(cfg_panel, 0, 0)

        log_panel = SectionPanel(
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

        split_panel = SectionPanel(
            "Train vs Validation vs Test Metrics",
            badge_text="HELD-OUT TEST",
            badge_variant="live",
        )
        self._split_metrics_table = QTableWidget(0, 4)
        self._split_metrics_table.setHorizontalHeaderLabels(
            ["Metric", "Train", "Validation", "Final Test"]
        )
        self._split_metrics_table.verticalHeader().setVisible(False)
        self._split_metrics_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._split_metrics_table.setMinimumHeight(180)
        s_hdr = self._split_metrics_table.horizontalHeader()
        s_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3):
            s_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        split_panel.body_layout.addWidget(self._split_metrics_table)
        top_grid.addWidget(split_panel, 0, 0)

        cm_panel = SectionPanel(
            "Confusion Matrix (Final Test Split)",
            badge_text="EVALUATION",
            badge_variant="info",
        )
        self._cm_table = QTableWidget(0, 0)
        self._cm_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._cm_table.setMinimumHeight(180)
        cm_panel.body_layout.addWidget(self._cm_table)
        top_grid.addWidget(cm_panel, 0, 1)
        top_grid.setColumnStretch(0, 1)
        top_grid.setColumnStretch(1, 1)
        layout.addLayout(top_grid)

        # Class-wise metrics + Leakage audit
        mid_grid = QGridLayout()
        mid_grid.setSpacing(10)

        class_panel = SectionPanel(
            "Per-Class Test Classification Report",
            badge_text="CLASS METRICS",
            badge_variant="info",
        )
        self._class_report_table = QTableWidget(0, 5)
        self._class_report_table.setHorizontalHeaderLabels(
            ["Class", "Precision", "Recall", "F1-Score", "Support"]
        )
        self._class_report_table.verticalHeader().setVisible(False)
        self._class_report_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._class_report_table.setMinimumHeight(140)
        c_hdr = self._class_report_table.horizontalHeader()
        c_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in (1, 2, 3, 4):
            c_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        class_panel.body_layout.addWidget(self._class_report_table)
        mid_grid.addWidget(class_panel, 0, 0)

        audit_panel = SectionPanel(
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
        self._cmp_plot.setBackground(COLORS["bg_input"])
        self._cmp_plot.showGrid(x=True, y=True, alpha=0.2)
        self._cmp_plot.setTitle(
            "Model Comparison (Test F1 / ROC-AUC)", color=COLORS["text_primary"], size="10pt"
        )
        self._cmp_plot.setLabel("left", "Score", color=COLORS["text_secondary"])
        self._cmp_plot.setMinimumHeight(180)
        chart_grid.addWidget(self._cmp_plot, 0, 0)

        self._fi_plot = pg.PlotWidget()
        self._fi_plot.setBackground(COLORS["bg_input"])
        self._fi_plot.showGrid(x=True, y=True, alpha=0.2)
        self._fi_plot.setTitle(
            "Top Feature Importances", color=COLORS["text_primary"], size="10pt"
        )
        self._fi_plot.setLabel("left", "Importance", color=COLORS["text_secondary"])
        self._fi_plot.setMinimumHeight(180)
        chart_grid.addWidget(self._fi_plot, 0, 1)

        chart_grid.setColumnStretch(0, 1)
        chart_grid.setColumnStretch(1, 1)
        layout.addLayout(chart_grid)
        return tab

    # ------------------------------------------------------------------
    # Tab 4: Model Registry
    # ------------------------------------------------------------------

    def _build_registry_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        btn_row = QHBoxLayout()
        self._validate_btn = QPushButton("Validate Selected Model")
        self._validate_btn.setObjectName("ActionButton")
        self._validate_btn.clicked.connect(self._on_validate_model_clicked)
        btn_row.addWidget(self._validate_btn)

        self._activate_btn = QPushButton("Set Active Model")
        self._activate_btn.setObjectName("ActionButton")
        self._activate_btn.clicked.connect(self._on_activate_model_clicked)
        btn_row.addWidget(self._activate_btn)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)

        self._registry_table = QTableWidget(0, 8)
        self._registry_table.setHorizontalHeaderLabels(
            ["ID", "Name", "Version", "Type", "Schema", "Validation", "Active", "SHA-256"]
        )
        self._registry_table.verticalHeader().setVisible(False)
        self._registry_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._registry_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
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
            self._status_lbl.setText("Cancelling training job safely...")
            self._cancel_btn.setEnabled(False)

    def _on_worker_progress(self, pct: int, message: str) -> None:
        self._progress_bar.setValue(pct)
        self._status_lbl.setText(message)

    def _on_training_completed(self, summary: dict) -> None:
        self._active_worker = None
        self._progress_bar.setValue(100)
        self._start_train_btn.setEnabled(True)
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
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText(f"Training cancelled: {reason}")
        self.reload_all_views()
        self.models_updated.emit()

    def _on_training_failed(self, error_msg: str) -> None:
        self._active_worker = None
        self._progress_bar.setValue(0)
        self._start_train_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._show_error(error_msg)
        self.reload_all_views()
        self.models_updated.emit()

    def _show_error(self, message: str) -> None:
        self._status_lbl.setText("ML operation reported an error.")
        self._error_banner.setText(f"ML Error: {message}")
        self._error_banner.setVisible(True)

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
        for d in datasets:
            self._train_dataset_combo.addItem(
                f"#{d.id} {d.file_name} ({d.dataset_key}, {d.total_rows} rows)"
            )
        if datasets:
            self._dataset_readiness_lbl.setText(
                f"{len(datasets)} imported dataset(s) available locally."
            )
        else:
            self._dataset_readiness_lbl.setText(
                "No CSV dataset imported yet — import CICIDS2017/UNSW-NB15 in Network Monitor."
            )

        models = self._ml.list_models(limit=50)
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
        visible_keys = [
            (k, lbl)
            for k, lbl in metric_keys
            if k in tr or k in va or k in te
        ]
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
            self._status_lbl.setText(
                f"Activated {info['model_name']} {info['model_version']}."
            )
            self._error_banner.setVisible(False)
            self.models_updated.emit()
        except Exception as exc:
            self._show_error(str(exc))
        self.reload_all_views()
