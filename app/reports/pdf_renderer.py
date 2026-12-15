"""Professional ReportLab PDF incident report renderer with page numbers & tables."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_HEADER_BG = colors.HexColor("#0F172A")
_SLATE_BG = colors.HexColor("#1E293B")
_ROW_ALT = colors.HexColor("#F8FAFC")
_BORDER = colors.HexColor("#CBD5E1")
_ACCENT_BLUE = colors.HexColor("#0284C7")
_TEXT_MAIN = colors.HexColor("#0F172A")
_TEXT_MUTED = colors.HexColor("#475569")


class _NumberedCanvas(canvas.Canvas):
    """Canvas printing AEGIS header bar & 'Page X of Y' footers across all pages."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, total_pages: int) -> None:
        self.saveState()
        self.setStrokeColor(_BORDER)
        self.setLineWidth(0.6)
        self.line(0.65 * inch, 0.55 * inch, LETTER[0] - 0.65 * inch, 0.55 * inch)
        self.setFont("Helvetica", 8)
        self.setFillColor(_TEXT_MUTED)
        self.drawString(
            0.65 * inch,
            0.38 * inch,
            "AEGIS Autonomous Cyber Threat Investigation System — Offline Audit Report",
        )
        self.drawRightString(
            LETTER[0] - 0.65 * inch,
            0.38 * inch,
            f"Page {self._pageNumber} of {total_pages}",
        )
        self.restoreState()


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    safe = escape(str(text if text is not None else "Unavailable")).replace("\n", "<br/>")
    return Paragraph(safe, style)


def _styled_table(
    rows: list[list[Any]],
    col_widths: list[float],
) -> Table:
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _SLATE_BG),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ROW_ALT]),
                ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def render_pdf_report(payload: dict[str, Any], destination: Path) -> tuple[int, str]:
    """Render structured 17-section ReportLab PDF document and return (size_bytes, sha256_hex)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AegisTitle",
        parent=base_styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        textColor=colors.white,
        leading=19,
    )
    subtitle_style = ParagraphStyle(
        "AegisSub",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        textColor=colors.HexColor("#CBD5E1"),
        leading=12,
    )
    h2_style = ParagraphStyle(
        "AegisH2",
        parent=base_styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        textColor=_ACCENT_BLUE,
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "AegisBody",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        textColor=_TEXT_MAIN,
        leading=12.5,
    )
    cell_style = ParagraphStyle(
        "AegisCell",
        parent=base_styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        textColor=_TEXT_MAIN,
        leading=10.5,
    )
    hdr_cell_style = ParagraphStyle(
        "AegisHdrCell",
        parent=base_styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8,
        textColor=colors.white,
        leading=10.5,
    )

    meta = payload["report_metadata"]
    ov = payload["incident_overview"]
    cls_sev = payload["classification_and_severity"]
    status_hist = payload["incident_status_and_history"]
    det = payload["detection_summary"]
    ml_sec = payload["ml_model_and_predictions"]
    ti_sec = payload["threat_intelligence_results"]
    facts_sec = payload["verified_facts_and_uncertainty"]
    recs_sec = payload["defensive_recommendations"]

    doc = SimpleDocTemplate(
        str(destination),
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.72 * inch,
        title=f"AEGIS Incident Report - {ov['incident_uid']}",
        author=ov.get("assigned_analyst", "AEGIS"),
    )
    usable_w = LETTER[0] - 1.3 * inch
    story: list[Any] = []

    # 1. AEGIS Banner & Report Metadata
    banner = Table(
        [
            [_p("AEGIS — INCIDENT INVESTIGATION REPORT", title_style)],
            [
                _p(
                    f"Report UID: {meta['report_uid']} | Generated: {meta['generated_at_utc']} | "
                    f"AEGIS v{meta['aegis_version']} (DB {meta['schema_version']})",
                    subtitle_style,
                )
            ],
        ],
        colWidths=[usable_w],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _HEADER_BG),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, 0), 10),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 8))

    # 2-4. Incident Overview, Classification, Severity & Status
    story.append(_p("1–4. Incident Overview, Classification, Severity & Status", h2_style))
    overview_rows = [
        [_p("Field", hdr_cell_style), _p("Value", hdr_cell_style)],
        [
            _p("Incident UID / Title", cell_style),
            _p(f"{ov['incident_uid']} — {ov['title']}", cell_style),
        ],
        [_p("Category", cell_style), _p(cls_sev["category"], cell_style)],
        [
            _p("Severity / Confirmation", cell_style),
            _p(
                f"{cls_sev['severity']} | {cls_sev['confirmation_state']} "
                f"({cls_sev['ml_vs_confirmed_notice']})",
                cell_style,
            ),
        ],
        [_p("Current Status", cell_style), _p(status_hist["current_status"], cell_style)],
        [_p("Assigned Analyst", cell_style), _p(ov["assigned_analyst"], cell_style)],
        [
            _p("Timestamps (UTC)", cell_style),
            _p(
                f"First Detected: {ov['first_detected_at']} | Created: {ov['created_at']} | "
                f"Updated: {ov['updated_at']}",
                cell_style,
            ),
        ],
        [_p("Content Digest (SHA-256)", cell_style), _p(meta["content_digest_sha256"], cell_style)],
    ]
    story.append(_styled_table(overview_rows, [usable_w * 0.28, usable_w * 0.72]))
    story.append(Spacer(1, 6))
    story.append(_p(f"Description: {ov['description']}", body_style))

    # 5-6. Associated Investigations & Detection Summary
    story.append(_p("5–6. Associated Investigations & Detection Summary", h2_style))
    story.append(
        _p(
            f"Linked Investigations: {det['linked_investigations_count']} | "
            f"Flows Evaluated: {det['total_evaluated_flows']} | "
            f"Suspicious ML Predictions: {det['total_suspicious_ml_flows']} | "
            f"Evidence Artifacts: {det['evidence_items_count']}",
            body_style,
        )
    )
    if payload["associated_investigations"]:
        inv_rows = [
            [
                _p("Investigation UID", hdr_cell_style),
                _p("Mode", hdr_cell_style),
                _p("Status", hdr_cell_style),
                _p("Steps", hdr_cell_style),
                _p("Summary", hdr_cell_style),
            ]
        ]
        for inv in payload["associated_investigations"]:
            inv_rows.append(
                [
                    _p(inv["investigation_uid"], cell_style),
                    _p(inv["request_type"], cell_style),
                    _p(inv["status"], cell_style),
                    _p(f"{inv['steps_executed']}/{inv['max_steps']}", cell_style),
                    _p(str(inv["summary"])[:240], cell_style),
                ]
            )
        story.append(Spacer(1, 4))
        story.append(
            _styled_table(
                inv_rows,
                [
                    usable_w * 0.17,
                    usable_w * 0.16,
                    usable_w * 0.12,
                    usable_w * 0.10,
                    usable_w * 0.45,
                ],
            )
        )
    else:
        story.append(_p("Unavailable: No linked investigations attached.", body_style))

    # 7. ML Model Information & Predictions
    story.append(_p("7. ML Model Information & Predictions (Statistical Signals)", h2_style))
    story.append(_p(ml_sec["status_note"], body_style))
    if ml_sec["models"]:
        m_rows = [
            [
                _p("Model", hdr_cell_style),
                _p("Algorithm / Type", hdr_cell_style),
                _p("Flows / Susp.", hdr_cell_style),
                _p("Class Distribution", hdr_cell_style),
            ]
        ]
        for m in ml_sec["models"]:
            m_rows.append(
                [
                    _p(f"{m['model_name']} {m['model_version']}", cell_style),
                    _p(f"{m['algorithm']} ({m['score_type']})", cell_style),
                    _p(f"{m['evaluated_flow_count']} / {m['suspicious_flow_count']}", cell_style),
                    _p(str(m["class_counts"]), cell_style),
                ]
            )
        story.append(Spacer(1, 4))
        story.append(
            _styled_table(
                m_rows,
                [usable_w * 0.25, usable_w * 0.25, usable_w * 0.16, usable_w * 0.34],
            )
        )

    # 8. Agent Findings
    story.append(_p("8. Agent Findings", h2_style))
    if payload["agent_findings"]:
        for idx, af in enumerate(payload["agent_findings"][:15], start=1):
            story.append(
                _p(
                    f"{idx}. [{af.get('originating_agent', 'agent')}] "
                    f"({af.get('severity', 'info')}) {af.get('title', '')} — "
                    f"{str(af.get('description', ''))[:240]}",
                    body_style,
                )
            )
    else:
        story.append(
            _p("Unavailable: No non-ML agent interpretation findings recorded.", body_style)
        )

    # 9. Evidence Inventory & Integrity Hashes
    story.append(_p("9 & 17. Evidence Inventory & SHA-256 Integrity Manifest", h2_style))
    if payload["evidence_inventory"]:
        ev_rows = [
            [
                _p("UID", hdr_cell_style),
                _p("Type / Tier", hdr_cell_style),
                _p("Origin Ref", hdr_cell_style),
                _p("Analyst?", hdr_cell_style),
                _p("SHA-256 (prefix)", hdr_cell_style),
            ]
        ]
        for ev in payload["evidence_inventory"][:30]:
            ev_rows.append(
                [
                    _p(ev["evidence_uid"], cell_style),
                    _p(f"{ev['evidence_type']} / {ev['epistemic_tier']}", cell_style),
                    _p(
                        f"{ev['source_agent_or_subsystem']}:{ev['original_source_ref']}",
                        cell_style,
                    ),
                    _p("Yes" if ev["is_analyst_generated"] else "No", cell_style),
                    _p(ev["sha256_hash"][:20] + "...", cell_style),
                ]
            )
        story.append(
            _styled_table(
                ev_rows,
                [
                    usable_w * 0.16,
                    usable_w * 0.24,
                    usable_w * 0.30,
                    usable_w * 0.10,
                    usable_w * 0.20,
                ],
            )
        )
    else:
        story.append(_p("Unavailable: No evidence records linked.", body_style))

    # 10–11. Correlated Entities & Timeline
    story.append(_p("10–11. Correlated Entities & Chronological Timeline", h2_style))
    if payload["correlated_entities"]:
        ent_txt = ", ".join(
            f"{e.get('entity')} ({', '.join(e.get('sources', []))})"
            for e in payload["correlated_entities"][:15]
        )
        story.append(_p(f"Correlated Entities: {ent_txt}", body_style))
    else:
        story.append(_p("Correlated Entities: None identified.", body_style))

    if payload["investigation_timeline"]:
        for idx, tl in enumerate(payload["investigation_timeline"][:15], start=1):
            story.append(
                _p(
                    f"T{idx}. [{tl.get('timestamp', 'Unavailable')}] "
                    f"{tl.get('agent_id', '')}: {str(tl.get('summary', ''))[:200]}",
                    body_style,
                )
            )
    else:
        story.append(_p("Timeline Events: Unavailable.", body_style))

    # 12–14. Threat Intelligence, Verified Facts & Missing Evidence
    story.append(_p("12–14. Threat Intelligence, Verified Facts & Limitations", h2_style))
    story.append(_p(f"Threat Intelligence: {ti_sec['status_note']}", body_style))
    for tm in ti_sec["matches"][:10]:
        story.append(_p(f"  - {tm.get('title', '')}: {tm.get('description', '')}", body_style))
    story.append(
        _p(f"Verified Facts Count: {len(facts_sec['verified_facts'])}", body_style)
    )
    for unc in facts_sec["uncertainty_notes"]:
        story.append(_p(f"  [Uncertainty] {unc}", body_style))
    if payload["missing_evidence_and_limitations"]:
        for gap in payload["missing_evidence_and_limitations"][:12]:
            story.append(_p(f"  [Limitation] {gap}", body_style))

    # 15. Analyst Notes & Conclusions
    story.append(_p("15. Analyst Notes & Conclusions", h2_style))
    if payload["analyst_notes_and_conclusions"]:
        for n in payload["analyst_notes_and_conclusions"]:
            story.append(
                _p(
                    f"[{n['created_at']}] ({n['note_type']}) {n['author']}: {n['content']}",
                    body_style,
                )
            )
    else:
        story.append(_p("No analyst notes or conclusions recorded yet.", body_style))

    # 16. Defensive Recommendations
    story.append(_p("16. Defensive Recommendations (Advisory Only)", h2_style))
    story.append(
        _p(
            f"Policy: {recs_sec['automation_policy']} | Auto-Executed: {recs_sec['auto_executed']}",
            body_style,
        )
    )
    if recs_sec["items"]:
        for idx, rec in enumerate(recs_sec["items"][:12], start=1):
            story.append(
                _p(
                    f"R{idx}. [{str(rec.get('severity', 'info')).upper()}] "
                    f"{rec.get('title', '')} — "
                    f"{str(rec.get('recommended_next_step') or rec.get('description', ''))[:240]}",
                    body_style,
                )
            )
    else:
        story.append(_p("No defensive recommendations attached.", body_style))

    doc.build(story, canvasmaker=_NumberedCanvas)
    raw_bytes = destination.read_bytes()
    return len(raw_bytes), hashlib.sha256(raw_bytes).hexdigest()
