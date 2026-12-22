"""Canonical 17-section report payload assembly with epistemic separation and redaction."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from app.config.logging_config import get_logger, redact_nested_value
from app.incidents.schemas import EPISTEMIC_TIER_LABELS
from app.services.incident_service import compute_canonical_sha256

logger = get_logger("reports.builder")


def _safe_json(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.warning("Corrupt JSON metadata encountered during report assembly: %s", exc)
        return fallback


def build_incident_report_payload(
    *,
    bundle: dict[str, Any],
    app_version: str,
    schema_version: str,
    report_format: str,
    report_uid: str = "preview",
) -> tuple[dict[str, Any], str]:
    """Assemble a sanitized, non-fabricated 17-section report dictionary and content digest."""
    incident = bundle["incident"]
    investigations = bundle.get("investigations") or []
    evidence_items = bundle.get("evidence_items") or []
    notes = bundle.get("notes") or []
    history = bundle.get("history") or []

    # Aggregate multi-investigation intelligence while keeping provenance exact
    total_evaluated = 0
    total_suspicious = 0
    model_infos: list[dict[str, Any]] = []
    agent_findings: list[dict[str, Any]] = []
    ml_predictions: list[dict[str, Any]] = []
    ti_matches: list[dict[str, Any]] = []
    verified_facts: list[dict[str, Any]] = []
    recommendations: list[dict[str, Any]] = []
    correlated_entities: list[dict[str, Any]] = []
    timeline_events: list[dict[str, Any]] = []
    missing_gaps: list[str] = []
    uncertainty_notes: list[str] = []
    inv_details: list[dict[str, Any]] = []

    seen_entities: set[str] = set()
    seen_gaps: set[str] = set()
    seen_unc: set[str] = set()

    for inv in investigations:
        inv_ep = _safe_json(getattr(inv, "epistemic_sections_json", "{}"), {})
        pred_sum = _safe_json(getattr(inv, "prediction_summary_json", "{}"), {})
        corr_ents = _safe_json(getattr(inv, "correlated_entities_json", "[]"), [])
        conf_assess = _safe_json(getattr(inv, "confidence_assessment_json", "{}"), {})
        agent_res = _safe_json(getattr(inv, "agent_results_json", "{}"), {})
        missing = _safe_json(inv.missing_evidence_json, [])
        warnings = _safe_json(inv.warnings_json, [])

        total_evaluated += int(getattr(inv, "evaluated_flow_count", 0) or 0)
        total_suspicious += int(getattr(inv, "suspicious_flow_count", 0) or 0)

        inv_details.append(
            {
                "investigation_id": inv.id,
                "investigation_uid": inv.investigation_uid,
                "title": inv.title,
                "request_type": inv.request_type,
                "status": inv.status,
                "steps_executed": inv.steps_executed,
                "max_steps": inv.max_steps,
                "duration_sec": inv.duration_sec,
                "started_at": inv.started_at.isoformat() if inv.started_at else "Unavailable",
                "completed_at": inv.completed_at.isoformat() if inv.completed_at else "Unavailable",
                "summary": inv.consolidated_summary or "Unavailable",
            }
        )

        if getattr(inv, "model_id", None) is not None or pred_sum:
            model_infos.append(
                {
                    "investigation_uid": inv.investigation_uid,
                    "model_id": getattr(inv, "model_id", pred_sum.get("model_id")),
                    "model_name": getattr(inv, "model_name", pred_sum.get("model_name"))
                    or "Unavailable",
                    "model_version": getattr(inv, "model_version", pred_sum.get("model_version"))
                    or "Unavailable",
                    "model_type": pred_sum.get("model_type", "Unavailable"),
                    "algorithm": pred_sum.get("algorithm", "Unavailable"),
                    "score_type": pred_sum.get("score_type", "Unavailable"),
                    "decision_threshold": pred_sum.get("decision_threshold"),
                    "evaluated_flow_count": getattr(inv, "evaluated_flow_count", 0),
                    "suspicious_flow_count": getattr(inv, "suspicious_flow_count", 0),
                    "class_counts": pred_sum.get("class_counts") or {},
                    "top_feature_importances": pred_sum.get("top_feature_importances") or [],
                }
            )

        for item in inv_ep.get("ml_predictions") or []:
            if isinstance(item, dict):
                ml_predictions.append({"investigation_uid": inv.investigation_uid, **item})
        for item in inv_ep.get("agent_interpretations") or []:
            if isinstance(item, dict):
                agent_findings.append({"investigation_uid": inv.investigation_uid, **item})
        for item in inv_ep.get("threat_intelligence_matches") or []:
            if isinstance(item, dict):
                ti_matches.append({"investigation_uid": inv.investigation_uid, **item})
        for item in inv_ep.get("verified_facts") or []:
            if isinstance(item, dict):
                verified_facts.append({"investigation_uid": inv.investigation_uid, **item})
        for item in inv_ep.get("analyst_recommendations") or []:
            if isinstance(item, dict):
                recommendations.append({"investigation_uid": inv.investigation_uid, **item})

        for ent in corr_ents if isinstance(corr_ents, list) else []:
            if isinstance(ent, dict):
                ekey = str(ent.get("entity", ""))
                if ekey and ekey not in seen_entities:
                    seen_entities.add(ekey)
                    correlated_entities.append(ent)

        inv_metrics = (
            (agent_res.get("investigation") or {}).get("metrics") or {}
            if isinstance(agent_res, dict)
            else {}
        )
        for tl in inv_metrics.get("timeline") or []:
            if isinstance(tl, dict):
                timeline_events.append({"investigation_uid": inv.investigation_uid, **tl})

        for g in [
            *(missing if isinstance(missing, list) else []),
            *(warnings if isinstance(warnings, list) else []),
        ]:
            g_str = str(g).strip()
            if g_str and g_str not in seen_gaps:
                seen_gaps.add(g_str)
                missing_gaps.append(g_str)

        for u in conf_assess.get("uncertainty_notes") or []:
            u_str = str(u).strip()
            if u_str and u_str not in seen_unc:
                seen_unc.add(u_str)
                uncertainty_notes.append(u_str)

    if not investigations:
        missing_gaps.append(
            "Unavailable: No completed LangGraph investigation is linked to this manual incident."
        )
    if not ti_matches:
        missing_gaps.append(
            "Unverified / Unavailable: No verified Threat Intelligence IOC matches are attached."
        )
    if not timeline_events:
        timeline_events = [
            {
                "timestamp": ev.timestamp_utc or "Unavailable",
                "agent_id": ev.source_agent_or_subsystem,
                "evidence_ref": ev.original_source_ref,
                "summary": ev.description,
            }
            for ev in evidence_items[:40]
        ]

    timeline_events.sort(key=lambda item: str(item.get("timestamp", "")))

    evidence_inventory = [
        {
            "evidence_uid": ev.evidence_uid,
            "evidence_type": ev.evidence_type,
            "epistemic_tier": ev.epistemic_tier,
            "tier_label": EPISTEMIC_TIER_LABELS.get(ev.epistemic_tier, ev.epistemic_tier),
            "source_agent_or_subsystem": ev.source_agent_or_subsystem,
            "original_source_ref": ev.original_source_ref,
            "timestamp_utc": ev.timestamp_utc or "Unavailable",
            "description": ev.description,
            "is_analyst_generated": ev.is_analyst_generated,
            "sha256_hash": ev.sha256_hash,
        }
        for ev in evidence_items
    ]

    notes_section = [
        {
            "note_uid": n.note_uid,
            "note_type": n.note_type,
            "author": n.author,
            "content": n.content,
            "referenced_evidence_uids": _safe_json(n.referenced_evidence_uids_json, []),
            "created_at": n.created_at.isoformat() if n.created_at else "Unavailable",
        }
        for n in notes
    ]

    history_section = [
        {
            "event_type": h.event_type,
            "actor": h.actor,
            "previous_value": h.previous_value,
            "new_value": h.new_value,
            "detail": h.detail,
            "created_at": h.created_at.isoformat() if h.created_at else "Unavailable",
        }
        for h in history
    ]

    # Deterministic content body excluding volatile wall-clock generation time for dedup digest
    core_sections = {
        "aegis_system": {
            "application": "AEGIS — Autonomous Cyber Threat Investigation System",
            "app_version": app_version,
            "schema_version": schema_version,
            "report_format": report_format.upper(),
        },
        "incident_overview": {
            "incident_id": incident.id,
            "incident_uid": incident.incident_uid,
            "title": incident.title,
            "description": incident.description or "No narrative description provided.",
            "assigned_analyst": incident.assigned_analyst,
            "first_detected_at": (
                incident.first_detected_at.isoformat()
                if incident.first_detected_at
                else "Unavailable"
            ),
            "created_at": incident.created_at.isoformat() if incident.created_at else "Unavailable",
            "updated_at": incident.updated_at.isoformat() if incident.updated_at else "Unavailable",
            "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
        },
        "classification_and_severity": {
            "category": incident.category,
            "severity": incident.severity,
            "confirmation_state": incident.confirmation_state,
            "ml_vs_confirmed_notice": (
                "Suspected ML or heuristic signals are NEVER classified as confirmed attacks "
                "without independent corroboration and explicit analyst attestation."
            ),
        },
        "incident_status_and_history": {
            "current_status": incident.status,
            "audit_history": history_section,
        },
        "associated_investigations": inv_details,
        "detection_summary": {
            "linked_investigations_count": len(inv_details),
            "total_evaluated_flows": total_evaluated,
            "total_suspicious_ml_flows": total_suspicious,
            "evidence_items_count": len(evidence_inventory),
            "advisory_recommendations_count": len(recommendations),
        },
        "ml_model_and_predictions": {
            "models": model_infos,
            "prediction_findings": ml_predictions,
            "status_note": (
                "No ML model inference recorded."
                if not model_infos
                else "ML scores represent model hypotheses requiring verification."
            ),
        },
        "agent_findings": agent_findings,
        "evidence_inventory": evidence_inventory,
        "correlated_entities": correlated_entities,
        "investigation_timeline": timeline_events,
        "threat_intelligence_results": {
            "matches": ti_matches,
            "status_note": (
                "Verified threat intelligence matches included above."
                if ti_matches
                else "Unverified / Unavailable: No confirmed threat-intelligence IOC hits recorded."
            ),
        },
        "verified_facts_and_uncertainty": {
            "verified_facts": verified_facts,
            "uncertainty_notes": uncertainty_notes
            or [
                "No additional statistical uncertainty notes; absence of evidence is not "
                "proof of benignity."
            ],
        },
        "missing_evidence_and_limitations": missing_gaps,
        "analyst_notes_and_conclusions": notes_section,
        "defensive_recommendations": {
            "automation_policy": "ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED",
            "auto_executed": False,
            "items": recommendations,
        },
        "integrity_metadata": {
            "evidence_sha256_manifest": [
                {
                    "evidence_uid": ev["evidence_uid"],
                    "source_ref": ev["original_source_ref"],
                    "is_analyst_generated": ev["is_analyst_generated"],
                    "sha256_hash": ev["sha256_hash"],
                }
                for ev in evidence_inventory
            ],
        },
    }

    # Deterministic content digest ignores prior report_exported events so cross-format exports
    # do not break duplicate detection when underlying incident evidence/notes have not changed.
    sanitized_core = redact_nested_value(core_sections)
    digest_core = {
        **sanitized_core,
        "incident_status_and_history": {
            "current_status": incident.status,
            "audit_history": [
                h
                for h in sanitized_core["incident_status_and_history"]["audit_history"]
                if h.get("event_type") != "report_exported"
            ],
        },
    }
    content_digest = compute_canonical_sha256(digest_core)
    full_payload = {
        "report_metadata": {
            "report_uid": report_uid,
            "generated_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            "report_format": report_format.upper(),
            "content_digest_sha256": content_digest,
            "aegis_version": app_version,
            "schema_version": schema_version,
        },
        **sanitized_core,
    }
    return redact_nested_value(full_payload), content_digest
