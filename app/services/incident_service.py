"""Service managing security incident lifecycles, evidence registry, and investigation links."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select

from app.config.logging_config import get_logger, redact_nested_value, redact_sensitive_text
from app.core.exceptions import IncidentError
from app.core.paths import ensure_within_directory
from app.database.database import DatabaseManager
from app.database.models.incident import (
    IncidentEvidenceRecord,
    IncidentHistoryRecord,
    IncidentNoteRecord,
    IncidentRecord,
    IncidentReportRecord,
)
from app.database.models.investigation import InvestigationRecord
from app.database.models.phase10 import CaseChecklistItemRecord, CaseMilestoneRecord
from app.incidents.schemas import (
    IncidentCreateRequest,
    IncidentFromInvestigationRequest,
    IncidentNoteRequest,
    IncidentSeverity,
    IncidentUpdateRequest,
    ManualEvidenceRequest,
)

logger = get_logger("services.incident")


def _safe_json(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def compute_canonical_sha256(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON evidence content."""
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class IncidentService:
    """Coordinates Phase 7 incident cases, centralized evidence provenance, and notes."""

    def __init__(self, database: DatabaseManager) -> None:
        self._database = database

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------

    def list_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[IncidentRecord]:
        return self._database.list_incidents(status=status, severity=severity, limit=limit)

    def get_incident(self, incident_id: int) -> IncidentRecord | None:
        return self._database.get_incident(incident_id)

    def list_evidence(
        self, incident_id: int, *, epistemic_tier: str | None = None
    ) -> list[IncidentEvidenceRecord]:
        return self._database.list_incident_evidence(incident_id, epistemic_tier=epistemic_tier)

    def list_notes(self, incident_id: int) -> list[IncidentNoteRecord]:
        return self._database.list_incident_notes(incident_id)

    def list_history(self, incident_id: int) -> list[IncidentHistoryRecord]:
        return self._database.list_incident_history(incident_id)

    def list_reports(
        self, *, incident_id: int | None = None, limit: int = 100
    ) -> list[IncidentReportRecord]:
        return self._database.list_incident_reports(incident_id=incident_id, limit=limit)

    def get_incident_bundle(self, incident_id: int) -> dict[str, Any]:
        """Return incident record, linked investigations, grouped evidence, notes, and reports."""
        incident = self._database.get_incident(incident_id)
        if incident is None:
            raise IncidentError(f"Incident #{incident_id} was not found.")

        linked_ids = _safe_json(incident.linked_investigation_ids_json, [])
        if not isinstance(linked_ids, list):
            linked_ids = []
        investigations: list[InvestigationRecord] = []
        for inv_id in linked_ids:
            try:
                inv = self._database.get_investigation(int(inv_id))
            except (TypeError, ValueError):
                inv = None
            if inv is not None:
                investigations.append(inv)

        evidence_items = self._database.list_incident_evidence(incident_id)
        grouped_evidence: dict[str, list[IncidentEvidenceRecord]] = defaultdict(list)
        for ev in evidence_items:
            grouped_evidence[ev.epistemic_tier].append(ev)

        notes = self._database.list_incident_notes(incident_id)
        history = self._database.list_incident_history(incident_id)
        reports = self._database.list_incident_reports(incident_id=incident_id, limit=50)

        return {
            "incident": incident,
            "investigations": investigations,
            "evidence_items": evidence_items,
            "grouped_evidence": dict(grouped_evidence),
            "notes": notes,
            "history": history,
            "reports": reports,
        }

    # ------------------------------------------------------------------
    # Creation & Investigation Conversion
    # ------------------------------------------------------------------

    def create_manual_incident(self, request: IncidentCreateRequest) -> IncidentRecord:
        """Create a standalone analyst-documented incident."""
        safe_title = redact_sensitive_text(request.title)
        safe_desc = redact_sensitive_text(request.description)
        safe_cat = redact_sensitive_text(request.category)
        safe_analyst = redact_sensitive_text(request.assigned_analyst)

        rec = self._database.create_incident(
            title=safe_title,
            description=safe_desc,
            category=safe_cat,
            severity=request.severity,
            status="New",
            confirmation_state=request.confirmation_state,
            assigned_analyst=safe_analyst,
            actor=safe_analyst,
            creation_detail="Manual incident record created by analyst.",
        )
        self._database.record_system_event(
            level="INFO",
            source="services.incident",
            title=f"Incident Created: {rec.incident_uid}",
            detail=f"manual | severity={rec.severity} | status={rec.status}",
            is_demo=False,
        )
        return rec

    @staticmethod
    def _infer_initial_severity(inv: InvestigationRecord) -> IncidentSeverity:
        findings = _safe_json(inv.correlated_findings_json, [])
        epistemic = _safe_json(getattr(inv, "epistemic_sections_json", "{}"), {})
        ti_hits = epistemic.get("threat_intelligence_matches") or []
        severities = {
            str(item.get("severity", "")).lower() for item in findings if isinstance(item, dict)
        }
        if any(
            str(t.get("severity", "")).lower() == "critical" for t in ti_hits if isinstance(t, dict)
        ):
            return "High"
        if "critical" in severities or "high" in severities:
            return "High"
        if "medium" in severities or int(getattr(inv, "suspicious_flow_count", 0) or 0) > 0:
            return "Medium"
        if findings:
            return "Low"
        return "Informational"

    @staticmethod
    def _infer_category(inv: InvestigationRecord) -> str:
        mode = inv.request_type or "full_investigation"
        mapping = {
            "full_investigation": "Multi-Signal Threat Investigation",
            "ml_threat_audit": "ML Anomaly & Classification Triage",
            "network_triage": "Network Traffic Anomaly",
            "log_audit": "System & Security Log Audit",
            "ioc_enrichment": "Threat Intelligence Match Review",
        }
        return mapping.get(mode, "Coordinated Investigation")

    def create_from_investigation(
        self, request: IncidentFromInvestigationRequest
    ) -> dict[str, Any]:
        """Convert a completed/partial InvestigationRecord into a Suspected incident."""
        inv = self._database.get_investigation(request.investigation_id)
        if inv is None:
            raise IncidentError(f"Investigation #{request.investigation_id} was not found.")
        if inv.status == "running":
            raise IncidentError(
                "Cannot create an incident from a still-running investigation; "
                "wait or cancel first."
            )

        title = redact_sensitive_text(
            (request.title or f"Incident from {inv.investigation_uid}: {inv.title}").strip()
        )
        desc = redact_sensitive_text(
            (
                request.description
                or (
                    f"Created from LangGraph investigation {inv.investigation_uid} "
                    f"(status={inv.status}, mode={inv.request_type}).\n\n"
                    f"Summary: {inv.consolidated_summary}\n"
                    "Note: ML predictions remain unverified indicators until analyst confirmation."
                )
            ).strip()
        )
        category = redact_sensitive_text((request.category or self._infer_category(inv)).strip())
        severity = request.severity or self._infer_initial_severity(inv)
        analyst = redact_sensitive_text(request.assigned_analyst)

        # Strict epistemic guardrail: never auto-confirm solely from automated ML/agent outputs
        rec = self._database.create_incident(
            title=title[:200],
            description=desc[:8000],
            category=category[:80],
            severity=severity,
            status="Investigating",
            confirmation_state="Suspected",
            assigned_analyst=analyst,
            primary_investigation_id=inv.id,
            linked_investigation_ids=[inv.id],
            first_detected_at=inv.started_at,
            actor=analyst,
            creation_detail=(
                f"Converted from investigation {inv.investigation_uid} (#{inv.id}); "
                "initialized cleanly as Suspected awaiting analyst confirmation."
            ),
        )
        added_ev = self._ingest_investigation_evidence(rec.id, inv)
        self._database.record_system_event(
            level="INFO",
            source="services.incident",
            title=f"Incident Created from Investigation: {rec.incident_uid}",
            detail=(
                f"source={inv.investigation_uid} | state=Suspected | "
                f"severity={rec.severity} | evidence_linked={added_ev}"
            ),
            is_demo=False,
        )
        return {"incident": rec, "evidence_added": added_ev}

    def link_investigation(
        self,
        incident_id: int,
        investigation_id: int,
        *,
        actor: str = "Local Analyst",
    ) -> dict[str, Any]:
        """Link an additional InvestigationRecord to an existing incident & ingest new evidence."""
        inv = self._database.get_investigation(investigation_id)
        if inv is None:
            raise IncidentError(f"Investigation #{investigation_id} was not found.")
        updated, newly_linked = self._database.link_investigation_to_incident(
            incident_id, investigation_id, actor=redact_sensitive_text(actor)
        )
        if updated is None:
            raise IncidentError(f"Incident #{incident_id} was not found.")
        added_ev = self._ingest_investigation_evidence(incident_id, inv)
        return {
            "incident": updated,
            "newly_linked": newly_linked,
            "evidence_added": added_ev,
        }

    def _ingest_investigation_evidence(self, incident_id: int, inv: InvestigationRecord) -> int:
        """Extract immutable evidence artifacts from an InvestigationRecord cleanly."""
        epistemic = _safe_json(getattr(inv, "epistemic_sections_json", "{}"), {})
        raw_ev_refs = _safe_json(inv.evidence_refs_json, [])
        pred_summary = _safe_json(getattr(inv, "prediction_summary_json", "{}"), {})

        batch: list[dict[str, Any]] = []

        # 1. Raw source evidence_refs (flows, predictions, logs, threat intel, model batches)
        for idx, ev in enumerate(raw_ev_refs if isinstance(raw_ev_refs, list) else [], start=1):
            if not isinstance(ev, dict):
                continue
            origin_agent = str(ev.get("originating_agent") or "orchestration")
            src_type = str(ev.get("source_type") or "evidence_item")
            ev_id = str(ev.get("evidence_id") or f"{inv.investigation_uid}_ev_{idx}")

            if src_type == "flow_prediction":
                ev_type = "ml_prediction"
                tier = "ml_predictions"
            elif src_type in {"network_flow", "network_flow_group"}:
                ev_type = "network_flow"
                tier = "verified_facts"
            elif src_type in {
                "system_log_group",
                "system_log_line",
                "log_temporal_cluster",
                "security_log_entry",
            }:
                ev_type = "log_record"
                tier = "verified_facts"
            elif src_type in {"local_threat_intel", "external_threat_intel"}:
                ev_type = "threat_intel_match"
                tier = "threat_intelligence_matches"
            elif src_type == "ml_inference_batch":
                ev_type = "ml_prediction"
                tier = "verified_facts"
            elif src_type.startswith("upstream:"):
                ev_type = "agent_finding"
                tier = "agent_interpretations"
            else:
                ev_type = "agent_finding"
                tier = "agent_interpretations"

            safe_payload = redact_nested_value(ev)
            batch.append(
                {
                    "investigation_id": inv.id,
                    "evidence_type": ev_type,
                    "epistemic_tier": tier,
                    "source_agent_or_subsystem": origin_agent,
                    "original_source_ref": f"{inv.investigation_uid}:{ev_id}",
                    "timestamp_utc": ev.get("timestamp"),
                    "description": redact_sensitive_text(str(ev.get("summary", ""))),
                    "payload": safe_payload,
                    "sha256_hash": compute_canonical_sha256(safe_payload),
                    "is_analyst_generated": False,
                }
            )

        # 2. Findings separated cleanly by epistemic tier (ML vs Agent vs TI vs Advice)
        tier_specs = (
            ("ml_predictions", "ml_prediction"),
            ("agent_interpretations", "agent_finding"),
            ("threat_intelligence_matches", "threat_intel_match"),
            ("analyst_recommendations", "agent_finding"),
        )
        for src_tier, ev_type in tier_specs:
            items = epistemic.get(src_tier) or []
            target_tier = (
                "defensive_recommendations" if src_tier == "analyst_recommendations" else src_tier
            )
            for idx, finding in enumerate(items if isinstance(items, list) else [], start=1):
                if not isinstance(finding, dict):
                    continue
                fid = str(finding.get("finding_id") or f"{src_tier}_{idx}")
                safe_payload = redact_nested_value(finding)
                batch.append(
                    {
                        "investigation_id": inv.id,
                        "evidence_type": ev_type,
                        "epistemic_tier": target_tier,
                        "source_agent_or_subsystem": str(
                            finding.get("originating_agent") or src_tier
                        ),
                        "original_source_ref": f"{inv.investigation_uid}:finding:{fid}",
                        "timestamp_utc": inv.completed_at.isoformat() if inv.completed_at else None,
                        "description": redact_sensitive_text(str(finding.get("title", ""))),
                        "payload": safe_payload,
                        "sha256_hash": compute_canonical_sha256(safe_payload),
                        "is_analyst_generated": False,
                    }
                )

        # 3. Record prediction summary provenance if ML ran on this investigation
        if pred_summary and getattr(inv, "model_id", None) is not None:
            safe_pred = redact_nested_value(
                {
                    "investigation_uid": inv.investigation_uid,
                    "model_id": inv.model_id,
                    "model_name": inv.model_name,
                    "model_version": inv.model_version,
                    **pred_summary,
                }
            )
            batch.append(
                {
                    "investigation_id": inv.id,
                    "evidence_type": "ml_prediction",
                    "epistemic_tier": "ml_predictions",
                    "source_agent_or_subsystem": "ml_service",
                    "original_source_ref": f"{inv.investigation_uid}:ml_summary:{inv.model_id}",
                    "timestamp_utc": inv.completed_at.isoformat() if inv.completed_at else None,
                    "description": (
                        f"ML evaluation summary for {inv.model_name} {inv.model_version or ''} "
                        f"({inv.evaluated_flow_count} flows, "
                        f"{inv.suspicious_flow_count} suspicious)."
                    ).strip(),
                    "payload": safe_pred,
                    "sha256_hash": compute_canonical_sha256(safe_pred),
                    "is_analyst_generated": False,
                }
            )

        # 4. Chronological timeline entries preserved as timeline_event artifacts
        agent_res = _safe_json(inv.agent_results_json, {})
        inv_agent_metrics = (
            (agent_res.get("investigation") or {}).get("metrics") or {}
            if isinstance(agent_res, dict)
            else {}
        )
        timeline = inv_agent_metrics.get("timeline") or []
        for idx, tl in enumerate(timeline if isinstance(timeline, list) else [], start=1):
            if not isinstance(tl, dict):
                continue
            safe_tl = redact_nested_value(tl)
            batch.append(
                {
                    "investigation_id": inv.id,
                    "evidence_type": "timeline_event",
                    "epistemic_tier": "agent_interpretations",
                    "source_agent_or_subsystem": str(tl.get("agent_id") or "investigation"),
                    "original_source_ref": (
                        f"{inv.investigation_uid}:timeline:{idx}:{tl.get('evidence_ref', '')}"
                    )[:160],
                    "timestamp_utc": str(tl.get("timestamp") or ""),
                    "description": redact_sensitive_text(str(tl.get("summary", ""))),
                    "payload": safe_tl,
                    "sha256_hash": compute_canonical_sha256(safe_tl),
                    "is_analyst_generated": False,
                }
            )

        return self._database.add_incident_evidence_batch(incident_id, batch)

    # ------------------------------------------------------------------
    # Lifecycle Updates & Analyst Notes
    # ------------------------------------------------------------------

    def update_incident(
        self,
        incident_id: int,
        request: IncidentUpdateRequest,
        *,
        actor: str = "Local Analyst",
    ) -> IncidentRecord:
        """Apply validated status/severity/confirmation/assignee updates."""
        current = self._database.get_incident(incident_id)
        if current is None:
            raise IncidentError(f"Incident #{incident_id} was not found.")

        safe_actor = redact_sensitive_text(actor)
        safe_reason = redact_sensitive_text(request.reason)

        # Prevent setting status='Closed' accidentally when unassigned & zero notes/review? Allowed
        # cleanly, but record exact state transitions in IncidentHistoryRecord.
        updated = self._database.update_incident(
            incident_id,
            title=redact_sensitive_text(request.title) if request.title is not None else None,
            description=(
                redact_sensitive_text(request.description)
                if request.description is not None
                else None
            ),
            category=(
                redact_sensitive_text(request.category) if request.category is not None else None
            ),
            severity=request.severity,
            status=request.status,
            confirmation_state=request.confirmation_state,
            assigned_analyst=(
                redact_sensitive_text(request.assigned_analyst)
                if request.assigned_analyst is not None
                else None
            ),
            actor=safe_actor,
            reason=safe_reason,
        )
        assert updated is not None
        return updated

    def add_note(
        self,
        incident_id: int,
        request: IncidentNoteRequest,
    ) -> IncidentNoteRecord:
        """Persist an analyst note/conclusion and mirror it in centralized evidence."""
        incident = self._database.get_incident(incident_id)
        if incident is None:
            raise IncidentError(f"Incident #{incident_id} was not found.")

        safe_author = redact_sensitive_text(request.author)
        safe_content = redact_sensitive_text(request.content)
        note = self._database.add_incident_note(
            incident_id=incident_id,
            note_type=request.note_type,
            author=safe_author,
            content=safe_content,
            referenced_evidence_uids=request.referenced_evidence_uids,
        )

        note_payload = {
            "note_uid": note.note_uid,
            "note_type": request.note_type,
            "author": safe_author,
            "content": safe_content,
            "referenced_evidence_uids": request.referenced_evidence_uids,
        }
        self._database.add_incident_evidence_batch(
            incident_id,
            [
                {
                    "investigation_id": incident.primary_investigation_id,
                    "evidence_type": "analyst_note",
                    "epistemic_tier": "analyst_conclusions",
                    "source_agent_or_subsystem": f"analyst:{safe_author}",
                    "original_source_ref": note.note_uid,
                    "timestamp_utc": note.created_at.isoformat(),
                    "description": f"[{request.note_type}] {safe_content[:180]}",
                    "payload": note_payload,
                    "sha256_hash": compute_canonical_sha256(note_payload),
                    "is_analyst_generated": True,
                }
            ],
        )
        return note

    def add_manual_evidence(
        self,
        incident_id: int,
        request: ManualEvidenceRequest,
        *,
        author: str = "Local Analyst",
    ) -> int:
        """Attach an analyst-submitted evidence item preserving distinction from source evidence."""
        incident = self._database.get_incident(incident_id)
        if incident is None:
            raise IncidentError(f"Incident #{incident_id} was not found.")

        safe_payload = redact_nested_value(request.payload or {})
        safe_desc = redact_sensitive_text(request.description)
        safe_ref = redact_sensitive_text(request.source_reference)
        safe_author = redact_sensitive_text(author)

        added = self._database.add_incident_evidence_batch(
            incident_id,
            [
                {
                    "investigation_id": incident.primary_investigation_id,
                    "evidence_type": request.evidence_type,
                    "epistemic_tier": request.epistemic_tier,
                    "source_agent_or_subsystem": f"analyst:{safe_author}",
                    "original_source_ref": safe_ref,
                    "timestamp_utc": None,
                    "description": safe_desc,
                    "payload": safe_payload,
                    "sha256_hash": compute_canonical_sha256(
                        {"ref": safe_ref, "desc": safe_desc, "payload": safe_payload}
                    ),
                    "is_analyst_generated": True,
                }
            ],
        )
        if added > 0:
            self._database.add_incident_history(
                incident_id=incident_id,
                event_type="manual_evidence_added",
                actor=safe_author,
                new_value=safe_ref,
                detail=safe_desc[:200],
            )
        else:
            logger.info(
                "failed to preserve duplicate check for incident #%d (ref=%s).",
                incident_id,
                safe_ref,
            )
        return added

    # ------------------------------------------------------------------
    # Phase 10.5 — Case Management Checklists, Milestones & Packages
    # ------------------------------------------------------------------

    _DEFAULT_CHECKLIST_STEPS: tuple[str, ...] = (
        "Validate source telemetry / flow provenance",
        "Verify ML predictions & rule evidence artifacts",
        "Correlate endpoint IOCs and asset context",
        "Document containment recommendation (advisory only)",
        "Complete analyst handoff & confirmation decision",
    )

    def ensure_default_checklist(
        self, *, target_type: str, target_id: int
    ) -> list[CaseChecklistItemRecord]:
        """Seed standard SOC triage checklist steps if none exist yet for the target."""
        if target_type not in {"incident", "investigation"}:
            raise IncidentError(f"Unsupported case target_type '{target_type}'.")
        with self._database.session_scope() as session:
            existing = list(
                session.scalars(
                    select(CaseChecklistItemRecord)
                    .where(
                        CaseChecklistItemRecord.target_type == target_type,
                        CaseChecklistItemRecord.target_id == target_id,
                    )
                    .order_by(CaseChecklistItemRecord.step_order.asc())
                ).all()
            )
            if not existing:
                for idx, title in enumerate(self._DEFAULT_CHECKLIST_STEPS, start=1):
                    session.add(
                        CaseChecklistItemRecord(
                            target_type=target_type,
                            target_id=target_id,
                            step_order=idx,
                            title=title,
                            status="pending",
                            assigned_analyst="Unassigned",
                        )
                    )
        return self.list_checklist_items(target_type=target_type, target_id=target_id)

    def list_checklist_items(
        self, *, target_type: str, target_id: int
    ) -> list[CaseChecklistItemRecord]:
        with self._database.session_scope() as session:
            return list(
                session.scalars(
                    select(CaseChecklistItemRecord)
                    .where(
                        CaseChecklistItemRecord.target_type == target_type,
                        CaseChecklistItemRecord.target_id == target_id,
                    )
                    .order_by(
                        CaseChecklistItemRecord.step_order.asc(), CaseChecklistItemRecord.id.asc()
                    )
                ).all()
            )

    def add_checklist_item(
        self,
        *,
        target_type: str,
        target_id: int,
        title: str,
        assigned_analyst: str = "Unassigned",
    ) -> CaseChecklistItemRecord:
        clean_title = redact_sensitive_text(title.strip())
        if not clean_title:
            raise IncidentError("Checklist item title must not be empty.")
        with self._database.session_scope() as session:
            current = list(
                session.scalars(
                    select(CaseChecklistItemRecord).where(
                        CaseChecklistItemRecord.target_type == target_type,
                        CaseChecklistItemRecord.target_id == target_id,
                    )
                ).all()
            )
            next_order = max((c.step_order for c in current), default=0) + 1
            rec = CaseChecklistItemRecord(
                target_type=target_type,
                target_id=target_id,
                step_order=next_order,
                title=clean_title[:192],
                status="pending",
                assigned_analyst=redact_sensitive_text(assigned_analyst)[:64] or "Unassigned",
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)
            return rec

    def update_checklist_item(
        self,
        item_id: int,
        *,
        status: str | None = None,
        assigned_analyst: str | None = None,
        notes: str | None = None,
    ) -> CaseChecklistItemRecord | None:
        allowed_statuses = {"pending", "in_progress", "completed", "skipped"}
        with self._database.session_scope() as session:
            rec = session.get(CaseChecklistItemRecord, item_id)
            if rec is None:
                return None
            if status is not None:
                if status not in allowed_statuses:
                    raise IncidentError(f"Unsupported checklist status '{status}'.")
                rec.status = status
            if assigned_analyst is not None:
                rec.assigned_analyst = redact_sensitive_text(assigned_analyst)[:64] or "Unassigned"
            if notes is not None:
                rec.notes = redact_sensitive_text(notes)
            rec.updated_at = datetime.now(UTC)
            session.flush()
            session.refresh(rec)
            return rec

    def add_milestone(
        self,
        *,
        target_type: str,
        target_id: int,
        milestone_type: str = "annotation",
        title: str,
        detail: str = "",
        actor: str = "Local Analyst",
    ) -> CaseMilestoneRecord:
        clean_title = redact_sensitive_text(title.strip())
        if not clean_title:
            raise IncidentError("Milestone title must not be empty.")
        with self._database.session_scope() as session:
            rec = CaseMilestoneRecord(
                target_type=target_type,
                target_id=target_id,
                milestone_type=milestone_type.strip()[:48] or "annotation",
                title=clean_title[:192],
                detail=redact_sensitive_text(detail),
                actor=redact_sensitive_text(actor)[:64] or "Local Analyst",
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)
            return rec

    def list_milestones(
        self, *, target_type: str, target_id: int, limit: int = 100
    ) -> list[CaseMilestoneRecord]:
        with self._database.session_scope() as session:
            return list(
                session.scalars(
                    select(CaseMilestoneRecord)
                    .where(
                        CaseMilestoneRecord.target_type == target_type,
                        CaseMilestoneRecord.target_id == target_id,
                    )
                    .order_by(CaseMilestoneRecord.id.asc())
                    .limit(limit)
                ).all()
            )

    def set_evidence_review_status(
        self,
        evidence_id: int,
        *,
        review_status: str,
        reviewer: str = "Local Analyst",
    ) -> IncidentEvidenceRecord | None:
        allowed = {"unreviewed", "verified", "disputed", "excluded"}
        clean_state = review_status.strip().lower()
        if clean_state not in allowed:
            raise IncidentError(f"Unsupported evidence review_status '{review_status}'.")
        with self._database.session_scope() as session:
            rec = session.get(IncidentEvidenceRecord, evidence_id)
            if rec is None:
                return None
            prior = getattr(rec, "review_status", "unreviewed")
            rec.review_status = clean_state
            rec.reviewer = redact_sensitive_text(reviewer)[:64]
            self._database.add_incident_history(
                incident_id=rec.incident_id,
                event_type="evidence_review_updated",
                actor=rec.reviewer or "Local Analyst",
                previous_value=prior,
                new_value=clean_state,
                detail=f"Evidence #{evidence_id} ({rec.evidence_uid}) marked '{clean_state}'.",
            )
            session.flush()
            session.refresh(rec)
            return rec

    def build_handoff_summary(self, incident_id: int) -> dict[str, Any]:
        """Generate structured shift-handoff summary keeping facts and hypotheses separate."""
        bundle = self.get_incident_bundle(incident_id)
        if bundle is None:
            raise IncidentError(f"Incident #{incident_id} was not found.")
        inc = bundle["incident"]
        ev_items = bundle.get("evidence_items") or []
        checklist = self.list_checklist_items(target_type="incident", target_id=incident_id)
        milestones = self.list_milestones(target_type="incident", target_id=incident_id)

        unreviewed_cnt = sum(
            1 for e in ev_items if getattr(e, "review_status", "unreviewed") == "unreviewed"
        )
        verified_cnt = sum(
            1 for e in ev_items if getattr(e, "review_status", "unreviewed") == "verified"
        )
        open_steps = [c.title for c in checklist if c.status in {"pending", "in_progress"}]
        return redact_nested_value(
            {
                "incident_uid": inc.incident_uid,
                "title": inc.title,
                "severity": inc.severity,
                "confirmation_state": inc.confirmation_state,
                "status": inc.status,
                "assigned_analyst": inc.assigned_analyst,
                "evidence_counts": {
                    "total": len(ev_items),
                    "verified": verified_cnt,
                    "unreviewed": unreviewed_cnt,
                },
                "checklist_progress": {
                    "total": len(checklist),
                    "completed": sum(1 for c in checklist if c.status == "completed"),
                    "remaining_steps": open_steps,
                },
                "recent_milestones": [
                    {
                        "type": m.milestone_type,
                        "title": m.title,
                        "actor": m.actor,
                        "created_at": m.created_at.isoformat() if m.created_at else "",
                    }
                    for m in milestones[-5:]
                ],
                "advisory_note": (
                    "Shift handoff summary preserves epistemic distinction; "
                    "automated remediation is disabled."
                ),
            }
        )

    def export_investigation_package(
        self,
        *,
        incident_id: int,
        reports_dir: Path,
    ) -> dict[str, Any]:
        """Export an auditable, redacted JSON case package + SHA-256 manifest within reports_dir."""
        bundle = self.get_incident_bundle(incident_id)
        if bundle is None:
            raise IncidentError(f"Incident #{incident_id} was not found.")
        inc = bundle["incident"]
        checklist = self.list_checklist_items(target_type="incident", target_id=incident_id)
        milestones = self.list_milestones(target_type="incident", target_id=incident_id)
        handoff = self.build_handoff_summary(incident_id)

        pkg = redact_nested_value(
            {
                "package_schema": "aegis.case_package.v1",
                "exported_at_utc": datetime.now(UTC).isoformat(),
                "incident": {
                    "id": inc.id,
                    "incident_uid": inc.incident_uid,
                    "title": inc.title,
                    "severity": inc.severity,
                    "confirmation_state": inc.confirmation_state,
                    "status": inc.status,
                    "assigned_analyst": inc.assigned_analyst,
                },
                "handoff_summary": handoff,
                "checklist": [
                    {
                        "step_order": c.step_order,
                        "title": c.title,
                        "status": c.status,
                        "assigned_analyst": c.assigned_analyst,
                        "notes": c.notes,
                    }
                    for c in checklist
                ],
                "milestones": [
                    {
                        "milestone_type": m.milestone_type,
                        "title": m.title,
                        "detail": m.detail,
                        "actor": m.actor,
                        "created_at": m.created_at.isoformat() if m.created_at else "",
                    }
                    for m in milestones
                ],
                "evidence_summary": [
                    {
                        "evidence_uid": e.evidence_uid,
                        "evidence_type": e.evidence_type,
                        "epistemic_tier": e.epistemic_tier,
                        "review_status": getattr(e, "review_status", "unreviewed"),
                        "reviewer": getattr(e, "reviewer", None),
                        "sha256_hash": e.sha256_hash,
                        "description": e.description,
                    }
                    for e in (bundle.get("evidence_items") or [])
                ],
            }
        )
        pkg_sha256 = compute_canonical_sha256(pkg)
        reports_dir.mkdir(parents=True, exist_ok=True)
        out_path = ensure_within_directory(
            reports_dir / f"case_package_{inc.incident_uid}.json",
            reports_dir,
            label="investigation case package export",
        )
        full_doc = {**pkg, "manifest_sha256": pkg_sha256}
        out_path.write_text(json.dumps(full_doc, indent=2, default=str), encoding="utf-8")
        return {"file_path": str(out_path), "manifest_sha256": pkg_sha256}
