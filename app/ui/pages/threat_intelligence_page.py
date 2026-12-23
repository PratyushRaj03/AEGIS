"""Threat Intelligence workspace for offline IOC management and privacy-first enrichment."""

from __future__ import annotations

import json
import re
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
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
from app.incidents.schemas import IncidentCreateRequest, ManualEvidenceRequest
from app.services.incident_service import IncidentService
from app.services.system_status import SystemStatusSnapshot
from app.services.threat_intel_service import ThreatIntelService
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
from app.workers.agent_workers import FeedUpdateWorker, ThreatIntelEnrichmentWorker
from app.workers.ingestion_workers import WorkerCoordinator

logger = get_logger("ui.threat_intelligence")


class _IOCEditorDialog(GlassDialog):
    """Modal editor for adding or editing a validated local IOC catalog entry."""

    def __init__(self, *, entry: dict[str, Any] | None = None, parent=None) -> None:
        super().__init__(
            "Edit Local IOC" if entry else "Add Local IOC Indicator",
            subtitle=(
                "Supported formats: IPv4, IPv6, CIDR (e.g. 203.0.113.0/24), Domain, "
                "HTTP(S) URL, MD5 / SHA-1 / SHA-256 hash."
            ),
            icon_name="intel",
            parent=parent,
        )
        self.setMinimumWidth(490)

        form = QFormLayout()
        self.indicator_edit = GlassInput(text=str(entry["indicator"]) if entry else "")
        self.severity_combo = QComboBox()
        for sev in ("critical", "high", "medium", "low", "info"):
            self.severity_combo.addItem(sev.upper(), sev)
        if entry:
            idx = self.severity_combo.findData(str(entry.get("severity", "high")).lower())
            if idx >= 0:
                self.severity_combo.setCurrentIndex(idx)
        else:
            self.severity_combo.setCurrentIndex(1)

        threat_val = str(entry.get("threat_type", "c2")) if entry else "c2"
        self.threat_type_edit = GlassInput(text=threat_val)
        self.source_edit = GlassInput(
            text=str(entry.get("source", "analyst_curated")) if entry else "analyst_curated"
        )
        self.confidence_spin = QDoubleSpinBox()
        self.confidence_spin.setRange(0.0, 1.0)
        self.confidence_spin.setSingleStep(0.05)
        self.confidence_spin.setValue(float(entry.get("confidence", 0.9)) if entry else 0.9)

        self.first_seen_edit = GlassInput(
            "Optional ISO date (defaults to UTC now)",
            text=str(entry.get("first_seen", "")) if entry else "",
        )
        self.tags_edit = GlassInput(
            "Comma-separated tags (e.g. botnet, c2)",
            text=", ".join(entry.get("tags", [])) if entry and entry.get("tags") else "",
        )
        self.desc_edit = QPlainTextEdit(str(entry.get("description", "")) if entry else "")
        self.desc_edit.setMaximumHeight(90)

        form.addRow("Indicator:", self.indicator_edit)
        form.addRow("Severity:", self.severity_combo)
        form.addRow("Threat Type:", self.threat_type_edit)
        form.addRow("Source:", self.source_edit)
        form.addRow("Confidence:", self.confidence_spin)
        form.addRow("First Observed:", self.first_seen_edit)
        form.addRow("Tags:", self.tags_edit)
        form.addRow("Description:", self.desc_edit)
        self.body_layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.body_layout.addWidget(buttons)


class ThreatIntelligencePage(BasePage):
    """Offline-first IOC catalog, privacy-preserving enrichment, and workflow handoff."""

    intelligence_updated = Signal()
    send_to_agent_requested = Signal(str)
    send_to_investigation_requested = Signal(str)
    incident_linked = Signal(int)

    def __init__(
        self,
        intel_service: ThreatIntelService,
        incident_service: IncidentService,
        worker_coordinator: WorkerCoordinator,
        *,
        default_external_enabled: bool = False,
        default_external_url: str = "",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._intel = intel_service
        self._incidents = incident_service
        self._workers = worker_coordinator
        self._active_worker: ThreatIntelEnrichmentWorker | None = None
        self._feed_worker: FeedUpdateWorker | None = None
        self._default_external_enabled = default_external_enabled
        self._default_external_url = default_external_url

        self._catalog_items: list[dict[str, Any]] = []
        self._enrichment_rows: list[dict[str, Any]] = []
        self._cached_iocs: list[dict[str, Any]] = []
        self._selected_indicator: str = ""
        self._selected_enrichment: dict[str, Any] | None = None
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
        self._build_tabs()
        self._build_handoff_bar()

        self.reload_all()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_header_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(10)

        layout.addWidget(GlassBadge("ACTIVE · THREAT INTELLIGENCE", "live"))
        privacy = QLabel(
            "Offline-first IOC catalog & enrichment. RFC1918 private IPs stay local; "
            "unavailable external verdicts stay strictly unverified."
        )
        privacy.setObjectName("MutedText")
        privacy.setWordWrap(True)
        layout.addWidget(privacy, 1)

        refresh_btn = GlassButton("Refresh", variant="secondary", icon_name="refresh")
        refresh_btn.clicked.connect(self.reload_all)
        layout.addWidget(refresh_btn)

        self._root_layout.addWidget(strip)

    def _build_metric_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)
        cards = (
            ("local_iocs", "Local Catalog IOCs", "0", "Offline local_indicators.json", "active"),
            (
                "categories",
                "IOC Categories",
                "0 TYPES",
                "IPv4 · IPv6 · CIDR · Domain · Hash · URL",
                "info",
            ),
            ("matches", "Verified Matches", "0", "Across persisted agent lookups", "standby"),
            ("unverified", "Unverified Lookups", "0", "Explicitly unavailable offline", "planned"),
        )
        for idx, (key, title, val, sub, state) in enumerate(cards):
            card = GlassCard(title, val, sub, state=state, is_demo=False)
            self._metric_cards[key] = card
            grid.addWidget(card, 0, idx)
            grid.setColumnStretch(idx, 1)
        self._root_layout.addLayout(grid)

    def _build_tabs(self) -> None:
        self._tabs = QTabWidget()
        apply_glass_tabs(self._tabs)

        # Tab 1: Local IOC Catalog Management
        catalog_tab = QWidget()
        cat_layout = QVBoxLayout(catalog_tab)
        cat_layout.setContentsMargins(8, 10, 8, 8)
        cat_layout.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self._cat_search = GlassSearchBar("Search IOC, threat type, source, description...")
        self._cat_search.textChanged.connect(self._reload_catalog)
        bar.addWidget(self._cat_search, 2)

        self._cat_type_combo = QComboBox()
        for label, val in (
            ("All Types", "ALL"),
            ("IPv4", "ipv4"),
            ("IPv6", "ipv6"),
            ("CIDR", "cidr"),
            ("Domain", "domain"),
            ("URL", "url"),
            ("Hash", "hash"),
        ):
            self._cat_type_combo.addItem(label, val)
        self._cat_type_combo.currentIndexChanged.connect(self._reload_catalog)
        bar.addWidget(self._cat_type_combo)

        self._cat_sev_combo = QComboBox()
        self._cat_sev_combo.addItem("All Severities", "ALL")
        for s in ("critical", "high", "medium", "low", "info"):
            self._cat_sev_combo.addItem(s.upper(), s)
        self._cat_sev_combo.currentIndexChanged.connect(self._reload_catalog)
        bar.addWidget(self._cat_sev_combo)

        clear_cat_btn = GlassButton("Clear Filters", variant="secondary")
        clear_cat_btn.clicked.connect(self._clear_catalog_filters)
        bar.addWidget(clear_cat_btn)
        cat_layout.addLayout(bar)

        action_bar = QHBoxLayout()
        action_bar.setSpacing(8)
        add_btn = GlassButton("+ Add IOC", variant="primary", icon_name="plus")
        add_btn.clicked.connect(self._add_ioc_dialog)
        action_bar.addWidget(add_btn)

        self._edit_btn = GlassButton("Edit", variant="secondary")
        self._edit_btn.setEnabled(False)
        self._edit_btn.clicked.connect(self._edit_selected_ioc)
        action_bar.addWidget(self._edit_btn)

        self._delete_btn = GlassButton("Delete", variant="danger", icon_name="trash")
        self._delete_btn.setEnabled(False)
        self._delete_btn.clicked.connect(self._delete_selected_ioc)
        action_bar.addWidget(self._delete_btn)

        import_btn = GlassButton("Import JSON/CSV", variant="secondary", icon_name="upload")
        import_btn.clicked.connect(self._import_ioc_file)
        action_bar.addWidget(import_btn)
        action_bar.addStretch(1)
        cat_layout.addLayout(action_bar)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(6)

        table_wrap = GlassPanel(
            "Local Offline Indicator Store",
            badge_text="OFFLINE JSON",
            badge_variant="live",
        )
        self._cat_empty = EmptyStateWidget(
            "No Matching Local Indicators",
            "Add an IOC manually or import a validated JSON/CSV indicator file.",
            badge_text="EMPTY",
            badge_variant="planned",
        )
        table_wrap.add_widget(self._cat_empty)

        self._cat_table = GlassTable(
            0,
            7,
            headers=[
                "Indicator",
                "Type",
                "Severity",
                "Threat Type",
                "Confidence",
                "Source",
                "Last Observed",
            ],
        )
        self._cat_table.setSortingEnabled(True)
        self._cat_table.setMinimumHeight(290)
        self._cat_table.itemSelectionChanged.connect(self._on_catalog_selected)
        table_wrap.add_widget(self._cat_table)
        splitter.addWidget(table_wrap)

        meta_wrap = GlassPanel(
            "Indicator Metadata & Lookup History",
            badge_text="METADATA",
            badge_variant="info",
        )
        self._cat_detail = QPlainTextEdit()
        self._cat_detail.setReadOnly(True)
        self._cat_detail.setPlainText(
            "Select a local IOC to inspect metadata and sighting history."
        )
        meta_wrap.add_widget(self._cat_detail)
        splitter.addWidget(meta_wrap)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        cat_layout.addWidget(splitter, 1)

        self._tabs.addTab(catalog_tab, "Local IOC Catalog")

        # Tab 2: Privacy-First IOC Enrichment
        enrich_tab = QWidget()
        enr_layout = QVBoxLayout(enrich_tab)
        enr_layout.setContentsMargins(8, 10, 8, 8)
        enr_layout.setSpacing(10)

        input_panel = GlassPanel(
            "IOC Enrichment Workbench",
            badge_text="ENRICHMENT",
            badge_variant="info",
        )
        self._enrich_input = QPlainTextEdit()
        self._enrich_input.setPlaceholderText("e.g. 198.51.100.77, evil.example.org, 192.168.1.50")
        self._enrich_input.setMaximumHeight(85)
        input_panel.add_widget(self._enrich_input)

        opt_row = QHBoxLayout()
        opt_row.setSpacing(10)
        self._ext_enable_cb = GlassToggle(
            "Optional External HTTP Lookup (Public Only — Never Sends Private IPs)",
            checked=self._default_external_enabled,
        )
        opt_row.addWidget(self._ext_enable_cb)

        self._ext_url_edit = GlassInput(
            "https://example-feed.local/lookup?indicator={indicator}",
            text=self._default_external_url,
        )
        opt_row.addWidget(self._ext_url_edit, 1)

        self._enrich_btn = GlassButton("Enrich Indicators", variant="primary", icon_name="intel")
        self._enrich_btn.clicked.connect(self._run_enrichment)
        opt_row.addWidget(self._enrich_btn)

        self._cancel_btn = GlassButton("Cancel", variant="danger", icon_name="cancel")
        self._cancel_btn.setVisible(False)
        self._cancel_btn.clicked.connect(self._cancel_enrichment)
        opt_row.addWidget(self._cancel_btn)

        self._progress_bar = QProgressBar()
        self._progress_bar.setFixedWidth(120)
        self._progress_bar.setVisible(False)
        opt_row.addWidget(self._progress_bar)
        input_panel.add_layout(opt_row)
        enr_layout.addWidget(input_panel)

        results_panel = GlassPanel(
            "Enrichment Verdicts",
            badge_text="VERIFIED SEPARATION",
            badge_variant="live",
        )
        self._enrich_empty = EmptyStateWidget(
            "No Enrichment Results Yet",
            "Submit indicators above to run ThreatIntelligenceAgent offline/adapter lookup.",
            badge_text="READY",
            badge_variant="planned",
        )
        results_panel.add_widget(self._enrich_empty)

        self._enrich_table = GlassTable(
            0,
            9,
            headers=[
                "Indicator",
                "Type",
                "Source",
                "Match Status",
                "Confidence / Class",
                "First Observed",
                "Last Observed",
                "Related Evidence",
                "Timestamp",
            ],
        )
        self._enrich_table.setSortingEnabled(True)
        self._enrich_table.setMinimumHeight(230)
        self._enrich_table.itemSelectionChanged.connect(self._on_enrichment_selected)
        results_panel.add_widget(self._enrich_table)
        enr_layout.addWidget(results_panel, 1)

        self._tabs.addTab(enrich_tab, "IOC Enrichment")

        # Tab 3: Phase 9.2 Public TI Feeds & Deduplicated Offline Cache
        feeds_tab = self._build_public_feeds_tab()
        self._tabs.addTab(feeds_tab, "Public Feeds · Offline Cache")

        # Tab 4: Enrichment Activity History
        hist_tab = QWidget()
        hist_layout = QVBoxLayout(hist_tab)
        hist_layout.setContentsMargins(8, 10, 8, 8)
        hist_panel = GlassPanel(
            "Recent Enrichment Activity",
            badge_text="SQLITE AUDIT",
            badge_variant="info",
        )
        self._hist_table = GlassTable(
            0,
            6,
            headers=[
                "Run ID",
                "Status",
                "Matches",
                "Unverified",
                "Private IPs",
                "Summary & Timestamp",
            ],
        )
        hist_panel.add_widget(self._hist_table)
        hist_layout.addWidget(hist_panel, 1)

        self._tabs.addTab(hist_tab, "Enrichment Activity")
        self._root_layout.addWidget(self._tabs, 1)

    def _build_handoff_bar(self) -> None:
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(8)

        self._selection_lbl = QLabel("Selected Indicator: None")
        self._selection_lbl.setObjectName("MonoText")
        layout.addWidget(self._selection_lbl, 1)

        self._to_agent_btn = GlassButton(
            "Analyze with AI Agent", variant="secondary", icon_name="agents"
        )
        self._to_agent_btn.setEnabled(False)
        self._to_agent_btn.clicked.connect(
            lambda: self.send_to_agent_requested.emit(self._selected_indicator)
        )
        layout.addWidget(self._to_agent_btn)

        self._to_inv_btn = GlassButton(
            "Launch Investigation", variant="primary", icon_name="investigation"
        )
        self._to_inv_btn.setEnabled(False)
        self._to_inv_btn.clicked.connect(
            lambda: self.send_to_investigation_requested.emit(self._selected_indicator)
        )
        layout.addWidget(self._to_inv_btn)

        self._to_inc_btn = GlassButton(
            "Create / Attach Incident", variant="secondary", icon_name="reports"
        )
        self._to_inc_btn.setEnabled(False)
        self._to_inc_btn.clicked.connect(self._attach_indicator_to_incident)
        layout.addWidget(self._to_inc_btn)

        self._root_layout.addWidget(strip)

    # ------------------------------------------------------------------
    # Data Refresh & Catalog Actions
    # ------------------------------------------------------------------

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        self.reload_all()

    def reload_all(self) -> None:
        self._reload_catalog()
        self._reload_feeds_and_cache()
        self._reload_overview_and_history()

    def _reload_overview_and_history(self) -> None:
        ov = self._intel.get_overview_and_history(limit=40)
        cats = ov["category_counts"]
        cat_desc = ", ".join(f"{k}:{v}" for k, v in sorted(cats.items())) or "No entries yet"
        self._metric_cards["local_iocs"].update_data(
            f"{ov['total_local_indicators']:,}",
            f"JSON catalog · {ov.get('cached_feed_iocs', 0):,} cached feed IOCs",
        )
        self._metric_cards["categories"].update_data(
            f"{len(cats)} TYPES",
            cat_desc[:64],
        )
        self._metric_cards["matches"].update_data(
            f"{ov['recent_matches']:,}",
            "Verified hits in persisted runs",
        )
        self._metric_cards["unverified"].update_data(
            f"{ov['unverified_lookups']:,}",
            "No local match / external offline",
        )

        act = ov["recent_activity"]
        self._hist_table.setRowCount(len(act))
        for idx, row in enumerate(act):
            vals = [
                str(row["run_uid"]),
                str(row["status"]),
                str(row["verified_matches"]),
                str(row["unverified"]),
                str(row["private_scope"]),
                f"{row['started_at']} · {row['summary']}",
            ]
            for c_idx, txt in enumerate(vals):
                self._hist_table.setItem(idx, c_idx, QTableWidgetItem(txt))

    def _clear_catalog_filters(self) -> None:
        self._cat_search.clear()
        self._cat_type_combo.setCurrentIndex(0)
        self._cat_sev_combo.setCurrentIndex(0)
        self._reload_catalog()

    def _reload_catalog(self) -> None:
        res = self._intel.load_local_catalog(
            search_text=self._cat_search.text(),
            category_filter=str(self._cat_type_combo.currentData() or "ALL"),
            severity_filter=str(self._cat_sev_combo.currentData() or "ALL"),
        )
        self._catalog_items = list(res["items"])
        has_rows = bool(self._catalog_items)
        self._cat_empty.setVisible(not has_rows)
        self._cat_table.setVisible(has_rows)

        self._cat_table.setSortingEnabled(False)
        self._cat_table.setRowCount(len(self._catalog_items))
        for r_idx, item in enumerate(self._catalog_items):
            vals = [
                item["indicator"],
                item["indicator_type"],
                item["severity"].upper(),
                item["threat_type"],
                f"{item['confidence']:.2f}",
                item["source"],
                item["last_seen"] or "—",
            ]
            for c_idx, txt in enumerate(vals):
                cell = QTableWidgetItem(txt)
                if c_idx == 2:
                    color = (
                        "#FB7185"
                        if item["severity"] in ("critical", "high")
                        else "#FBBF24" if item["severity"] == "medium" else "#38BDF8"
                    )
                    cell.setForeground(QColor(color))
                self._cat_table.setItem(r_idx, c_idx, cell)
        self._cat_table.setSortingEnabled(True)

    def _on_catalog_selected(self) -> None:
        selected = self._cat_table.selectedItems()
        if not selected:
            self._edit_btn.setEnabled(False)
            self._delete_btn.setEnabled(False)
            return
        row_idx = selected[0].row()
        ind = self._cat_table.item(row_idx, 0).text()
        entry = next((x for x in self._catalog_items if x["indicator"] == ind), None)
        self._edit_btn.setEnabled(entry is not None)
        self._delete_btn.setEnabled(entry is not None)
        if entry is None:
            return

        self._set_selected_indicator(ind, enrichment=None)
        hist = self._intel.get_overview_and_history(indicator_filter=ind, limit=25)
        lines = [
            f"Indicator: {entry['indicator']} ({entry['indicator_type']})",
            f"Private / Reserved IP Scope: {entry['private_scope']}",
            f"Severity: {entry['severity'].upper()} | Confidence: {entry['confidence']:.2f}",
            f"Threat Type: {entry['threat_type']} | Source: {entry['source']}",
            f"First Observed: {entry['first_seen'] or '—'}",
            f"Last Observed: {entry['last_seen'] or '—'}",
            f"Description: {entry['description'] or '—'}",
            "",
            "Raw Catalog Metadata:",
            json.dumps(entry["raw_metadata"], indent=2, default=str),
            "",
            f"Matching Enrichment History ({len(hist['recent_activity'])} run(s)):",
        ]
        for h in hist["recent_activity"]:
            lines.append(f"  • [{h['started_at']}] {h['run_uid']}: {h['summary']}")
        if not hist["recent_activity"]:
            lines.append("  • No enrichment lookups recorded for this indicator yet.")
        self._cat_detail.setPlainText("\n".join(lines))

    def _on_enrichment_selected(self) -> None:
        selected = self._enrich_table.selectedItems()
        if not selected:
            return
        row_idx = selected[0].row()
        ind = self._enrich_table.item(row_idx, 0).text()
        enr = next((r for r in self._enrichment_rows if r["indicator"] == ind), None)
        self._set_selected_indicator(ind, enrichment=enr)

    def _set_selected_indicator(
        self, indicator: str, *, enrichment: dict[str, Any] | None
    ) -> None:
        self._selected_indicator = indicator
        self._selected_enrichment = enrichment
        has_sel = bool(indicator)
        self._selection_lbl.setText(f"Selected Indicator: {indicator or 'None'}")
        self._to_agent_btn.setEnabled(has_sel)
        self._to_inv_btn.setEnabled(has_sel)
        self._to_inc_btn.setEnabled(has_sel)

    def _add_ioc_dialog(self) -> None:
        dlg = _IOCEditorDialog(parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            tags = [t.strip() for t in dlg.tags_edit.text().split(",") if t.strip()]
            self._intel.upsert_indicator(
                indicator=dlg.indicator_edit.text(),
                severity=str(dlg.severity_combo.currentData()),
                threat_type=dlg.threat_type_edit.text(),
                source=dlg.source_edit.text(),
                confidence=dlg.confidence_spin.value(),
                description=dlg.desc_edit.toPlainText(),
                first_seen=dlg.first_seen_edit.text(),
                tags=tags,
            )
            self.reload_all()
            self.intelligence_updated.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Invalid IOC Indicator", str(exc))

    def _edit_selected_ioc(self) -> None:
        entry = next(
            (x for x in self._catalog_items if x["indicator"] == self._selected_indicator), None
        )
        if entry is None:
            return
        dlg = _IOCEditorDialog(entry=entry, parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            tags = [t.strip() for t in dlg.tags_edit.text().split(",") if t.strip()]
            self._intel.upsert_indicator(
                indicator=dlg.indicator_edit.text(),
                severity=str(dlg.severity_combo.currentData()),
                threat_type=dlg.threat_type_edit.text(),
                source=dlg.source_edit.text(),
                confidence=dlg.confidence_spin.value(),
                description=dlg.desc_edit.toPlainText(),
                first_seen=dlg.first_seen_edit.text(),
                tags=tags,
                original_indicator=entry["indicator"],
            )
            self.reload_all()
            self.intelligence_updated.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Invalid IOC Edit", str(exc))

    def _delete_selected_ioc(self) -> None:
        if not self._selected_indicator:
            return
        ans = QMessageBox.question(
            self,
            "Confirm IOC Deletion",
            f"Delete local indicator '{self._selected_indicator}' from local_indicators.json?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        try:
            if self._intel.delete_indicator(self._selected_indicator):
                self._set_selected_indicator("", enrichment=None)
                self.reload_all()
                self.intelligence_updated.emit()
        except Exception as exc:
            QMessageBox.warning(self, "IOC Deletion Error", str(exc))

    def _import_ioc_file(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "Import Local IOC Catalog",
            str(self._intel._ti_dir),
            "IOC Files (*.json *.csv)",
        )
        if not chosen:
            return
        try:
            summary = self._intel.import_local_file(chosen)
            self.reload_all()
            self.intelligence_updated.emit()
            QMessageBox.information(
                self,
                "IOC Import Complete",
                f"Source: {summary['source_file']}\n"
                f"Imported: {summary['imported']} · Updated: {summary['updated']} · "
                f"Skipped: {summary['skipped']}",
            )
        except Exception as exc:
            QMessageBox.warning(self, "IOC Import Failed", str(exc))

    # ------------------------------------------------------------------
    # Enrichment Worker
    # ------------------------------------------------------------------

    def _run_enrichment(self) -> None:
        if self._active_worker is not None:
            return
        raw_text = self._enrich_input.toPlainText().strip()
        tokens = [t.strip() for t in re.split(r"[\n,;]+", raw_text) if t.strip()]
        if not tokens:
            QMessageBox.information(
                self, "No Indicators", "Enter at least one IPv4, IPv6, CIDR, domain, URL, or hash."
            )
            return

        worker = ThreatIntelEnrichmentWorker(
            self._intel,
            tokens,
            enable_external=self._ext_enable_cb.isChecked(),
            external_url=self._ext_url_edit.text().strip(),
        )
        self._active_worker = worker
        worker.progress_changed.connect(self._on_enrich_progress)
        worker.completed.connect(self._on_enrich_completed)
        worker.failed.connect(self._on_enrich_failed)
        worker.cancelled.connect(self._on_enrich_cancelled)
        worker.finished.connect(self._on_enrich_finished)

        self._enrich_btn.setEnabled(False)
        self._cancel_btn.setVisible(True)
        self._progress_bar.setVisible(True)
        self._progress_bar.setValue(0)
        self._workers.start_worker(worker)

    def _cancel_enrichment(self) -> None:
        if self._active_worker is not None:
            self._active_worker.request_cancel()

    def _on_enrich_progress(self, pct: int, _msg: str) -> None:
        self._progress_bar.setValue(pct)

    def _on_enrich_completed(self, payload: dict[str, Any]) -> None:
        rows = list(payload.get("enrichments") or [])
        self._enrichment_rows = rows
        has_rows = bool(rows)
        self._enrich_empty.setVisible(not has_rows)
        self._enrich_table.setVisible(has_rows)

        self._enrich_table.setSortingEnabled(False)
        self._enrich_table.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            conf_str = (
                f"{float(row['confidence']):.2f} · {row['classification']}"
                if row["confidence"] is not None
                else str(row["classification"])
            )
            vals = [
                row["indicator"],
                row["indicator_type"],
                row["source"],
                row["match_status"],
                conf_str,
                row["first_observed"] or "—",
                row["last_observed"] or "—",
                row["related_evidence"],
                row["lookup_timestamp"],
            ]
            status = row["match_status"]
            status_color = (
                "#FB7185"
                if status in ("matched_local", "matched_external")
                else "#38BDF8" if status == "internal_private_scope" else "#9CA3AF"
            )
            for c_idx, txt in enumerate(vals):
                cell = QTableWidgetItem(txt)
                if c_idx == 3:
                    cell.setForeground(QColor(status_color))
                self._enrich_table.setItem(r_idx, c_idx, cell)
        self._enrich_table.setSortingEnabled(True)

        if has_rows:
            self._enrich_table.selectRow(0)
        self._reload_overview_and_history()
        self.intelligence_updated.emit()

        invalid = payload.get("invalid_entries") or []
        if invalid:
            QMessageBox.information(
                self,
                "Partial Enrichment",
                f"Enriched {len(rows)} valid indicator(s); skipped {len(invalid)} invalid entry "
                f"(first error: {invalid[0]['error']}).",
            )

    def _on_enrich_failed(self, err: str) -> None:
        QMessageBox.warning(self, "Enrichment Error", err)

    def _on_enrich_cancelled(self, msg: str) -> None:
        logger.info("IOC enrichment cancelled: %s", msg)

    def _on_enrich_finished(self) -> None:
        self._active_worker = None
        self._enrich_btn.setEnabled(True)
        self._cancel_btn.setVisible(False)
        self._progress_bar.setVisible(False)

    # ------------------------------------------------------------------
    # Incident Handoff
    # ------------------------------------------------------------------

    def _attach_indicator_to_incident(self) -> None:
        ind = self._selected_indicator
        if not ind:
            return
        try:
            enr = self._selected_enrichment
            status = enr["match_status"] if enr else "catalog_indicator"
            desc = (
                f"Threat Intelligence indicator '{ind}' (status={status}). "
                f"{enr['related_evidence'] if enr else 'Matched/reviewed in Local IOC Catalog.'}"
            )
            inc = self._incidents.create_manual_incident(
                IncidentCreateRequest(
                    title=f"Threat Intel Review: {ind}",
                    description=desc,
                    category="Threat Intelligence Review",
                    severity="Medium" if status in ("matched_local", "matched_external") else "Low",
                    confirmation_state="Suspected",
                    assigned_analyst="Local Analyst",
                )
            )
            self._incidents.add_manual_evidence(
                inc.id,
                ManualEvidenceRequest(
                    evidence_type="threat_intel_match",
                    epistemic_tier="threat_intelligence_matches",
                    source_reference=ind,
                    description=desc[:4000],
                    payload=enr or {"indicator": ind, "source": "local_ioc_catalog"},
                ),
                author="Local Analyst",
            )
            self.intelligence_updated.emit()
            self.incident_linked.emit(inc.id)
        except Exception as exc:
            QMessageBox.warning(self, "Incident Error", str(exc))

    # ------------------------------------------------------------------
    # Phase 9.2 Public Feeds & Cached IOC Explorer
    # ------------------------------------------------------------------

    def _build_public_feeds_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        feeds_panel = GlassPanel(
            "Free Public Threat Intelligence Feeds (Zero API Key · Explicit Opt-In)",
            badge_text="PUBLIC FEEDS",
            badge_variant="info",
        )
        ctrl = QHBoxLayout()
        ctrl.setSpacing(8)
        self._feed_opt_in_cb = GlassToggle(
            "Authorize HTTPS Feed Sync (No Local Data Uploaded)"
        )
        ctrl.addWidget(self._feed_opt_in_cb)

        self._update_feed_btn = GlassButton(
            "Update Selected Feed", variant="primary", icon_name="refresh"
        )
        self._update_feed_btn.clicked.connect(self._on_update_selected_feed)
        ctrl.addWidget(self._update_feed_btn)

        self._import_snap_btn = GlassButton(
            "Import Local Feed Snapshot", variant="secondary", icon_name="upload"
        )
        self._import_snap_btn.clicked.connect(self._on_import_feed_snapshot)
        ctrl.addWidget(self._import_snap_btn)

        self._feed_cancel_btn = GlassButton("Cancel Sync", variant="danger", icon_name="cancel")
        self._feed_cancel_btn.setVisible(False)
        self._feed_cancel_btn.clicked.connect(self._on_cancel_feed_sync)
        ctrl.addWidget(self._feed_cancel_btn)
        ctrl.addStretch(1)
        feeds_panel.body_layout.addLayout(ctrl)

        self._feeds_table = GlassTable(
            0,
            6,
            headers=["Feed Key", "Feed Name", "License / Access", "IOC Types", "Status", "IOCs"],
        )
        self._feeds_table.setMinimumHeight(130)
        feeds_panel.body_layout.addWidget(self._feeds_table)
        layout.addWidget(feeds_panel)

        cache_panel = GlassPanel(
            "Deduplicated Offline IOC Cache & Provenance Search",
            badge_text="SQLITE CACHE",
            badge_variant="live",
        )
        s_row = QHBoxLayout()
        self._cache_search = GlassSearchBar("Search cached IPv4, IPv6, Domain, URL, Hash, CVE...")
        self._cache_search.textChanged.connect(self._reload_cached_iocs)
        s_row.addWidget(self._cache_search, 2)

        self._cache_type_combo = QComboBox()
        for label, val in (
            ("All IOC Types", "ALL"),
            ("IPv4", "ipv4"),
            ("IPv6", "ipv6"),
            ("Domain", "domain"),
            ("URL", "url"),
            ("Hash", "hash"),
            ("CVE", "cve"),
        ):
            self._cache_type_combo.addItem(label, val)
        self._cache_type_combo.currentIndexChanged.connect(self._reload_cached_iocs)
        s_row.addWidget(self._cache_type_combo)

        self._cache_feed_combo = QComboBox()
        self._cache_feed_combo.addItem("All Sources", "ALL")
        for fkey in ("cisa_kev", "urlhaus_recent", "threatfox_recent", "feodo_tracker"):
            self._cache_feed_combo.addItem(fkey, fkey)
        self._cache_feed_combo.currentIndexChanged.connect(self._reload_cached_iocs)
        s_row.addWidget(self._cache_feed_combo)
        cache_panel.body_layout.addLayout(s_row)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self._cache_table = GlassTable(
            0,
            7,
            headers=[
                "IOC Value",
                "Type",
                "Severity",
                "Confidence",
                "Primary Feed",
                "Freshness",
                "Last Seen UTC",
            ],
        )
        self._cache_table.setSortingEnabled(True)
        self._cache_table.setMinimumHeight(180)
        self._cache_table.itemSelectionChanged.connect(self._on_cached_ioc_selected)
        splitter.addWidget(self._cache_table)

        self._cache_detail = QPlainTextEdit()
        self._cache_detail.setReadOnly(True)
        self._cache_detail.setPlainText(
            "Select any cached IOC to inspect multi-source attribution, provenance URL, "
            "first/last retrieval timestamps, and cache expiry."
        )
        splitter.addWidget(self._cache_detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        cache_panel.body_layout.addWidget(splitter, 1)
        layout.addWidget(cache_panel, 1)
        return tab

    def _reload_feeds_and_cache(self) -> None:
        feeds = self._intel.list_public_feeds()
        self._feeds_table.setRowCount(len(feeds))
        for idx, f in enumerate(feeds):
            vals = [
                f["feed_key"],
                f["feed_name"],
                f["license_terms"],
                ", ".join(f["ioc_types"]),
                f"{f['last_status']} ({f['last_fetch_at']})",
                str(f["ioc_count"]),
            ]
            for c_idx, txt in enumerate(vals):
                self._feeds_table.setItem(idx, c_idx, QTableWidgetItem(txt))
        self._reload_cached_iocs()

    def _reload_cached_iocs(self) -> None:
        rows = self._intel.search_cached_iocs(
            query=self._cache_search.text().strip(),
            ioc_type=str(self._cache_type_combo.currentData() or "ALL"),
            source_feed=str(self._cache_feed_combo.currentData() or "ALL"),
            limit=200,
        )
        self._cached_iocs = rows
        self._cache_table.setSortingEnabled(False)
        self._cache_table.setRowCount(len(rows))
        for idx, item in enumerate(rows):
            vals = [
                item["canonical_value"],
                item["ioc_type"],
                item["severity"].upper(),
                f"{item['confidence']:.2f}",
                item["source_feed"],
                item["freshness"],
                item["last_seen_at"],
            ]
            for c_idx, txt in enumerate(vals):
                cell = QTableWidgetItem(txt)
                if c_idx == 0:
                    cell.setData(Qt.ItemDataRole.UserRole, item["id"])
                self._cache_table.setItem(idx, c_idx, cell)
        self._cache_table.setSortingEnabled(True)

    def _on_cached_ioc_selected(self) -> None:
        sel = self._cache_table.selectedItems()
        if not sel:
            return
        id_item = self._cache_table.item(sel[0].row(), 0)
        ioc_id = id_item.data(Qt.ItemDataRole.UserRole) if id_item else None
        rec = next((r for r in self._cached_iocs if r["id"] == ioc_id), None)
        if rec is None:
            return
        self._selected_indicator = rec["canonical_value"]
        self._selection_lbl.setText(f"Selected Indicator: {self._selected_indicator}")
        self._to_agent_btn.setEnabled(True)
        self._to_inv_btn.setEnabled(True)
        self._to_inc_btn.setEnabled(True)
        self._cache_detail.setPlainText(
            "\n".join(
                [
                    f"Canonical IOC: {rec['canonical_value']} ({rec['ioc_type']})",
                    f"Severity: {rec['severity'].upper()}  |  Confidence: {rec['confidence']:.2f}",
                    f"Sources: {', '.join(rec['sources'])}",
                    f"Provenance URL: {rec['provenance_url']}",
                    f"Description: {rec['description']}",
                    f"First Retrieved: {rec['first_seen_at']}",
                    f"Last Retrieved: {rec['last_seen_at']}",
                    f"Expires At: {rec['expires_at']} ({rec['freshness']})",
                ]
            )
        )

    def _selected_feed_key(self) -> str:
        row = self._feeds_table.currentRow()
        if row >= 0 and self._feeds_table.item(row, 0):
            return self._feeds_table.item(row, 0).text().strip()
        return "cisa_kev"

    def _on_update_selected_feed(self) -> None:
        if self._feed_worker is not None:
            return
        if not self._feed_opt_in_cb.isChecked():
            QMessageBox.information(
                self,
                "Opt-In Required",
                "Enable 'Authorize HTTPS Feed Sync' first. AEGIS never performs automatic "
                "external lookups without explicit analyst consent.",
            )
            return
        feed_key = self._selected_feed_key()
        self._update_feed_btn.setEnabled(False)
        self._feed_cancel_btn.setVisible(True)
        worker = FeedUpdateWorker(self._intel, feed_key, opt_in_external=True)
        self._feed_worker = worker
        worker.completed.connect(self._on_feed_sync_done)
        worker.failed.connect(lambda err: QMessageBox.warning(self, "Feed Sync Unavailable", err))
        worker.finished.connect(self._on_feed_sync_finished)
        self._workers.start_worker(worker)

    def _on_cancel_feed_sync(self) -> None:
        if self._feed_worker is not None:
            self._feed_worker.request_cancel()

    def _on_feed_sync_done(self, summary: dict) -> None:
        QMessageBox.information(
            self,
            "Feed Updated",
            f"Feed '{summary['feed_key']}' cached {summary['parsed']} IOCs "
            f"(inserted={summary['inserted']}, updated={summary['updated']}).",
        )
        self.reload_all()
        self.intelligence_updated.emit()

    def _on_feed_sync_finished(self) -> None:
        self._feed_worker = None
        self._update_feed_btn.setEnabled(True)
        self._feed_cancel_btn.setVisible(False)
        self._reload_feeds_and_cache()

    def _on_import_feed_snapshot(self) -> None:
        feed_key = self._selected_feed_key()
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            f"Import Local Snapshot for {feed_key}",
            str(self._intel._paths.threat_intel_dir),
            "Feed Snapshots (*.json *.csv *.txt);;All Files (*.*)",
        )
        if not chosen:
            return
        try:
            res = self._intel.ingest_local_feed_snapshot(feed_key, chosen)
            self.reload_all()
            self.intelligence_updated.emit()
            QMessageBox.information(
                self,
                "Offline Snapshot Imported",
                f"Imported {res['parsed']} IOC(s) for '{feed_key}' offline "
                f"(inserted={res['inserted']}, updated={res['updated']}).",
            )
        except Exception as exc:
            QMessageBox.warning(self, "Snapshot Import Error", str(exc))
