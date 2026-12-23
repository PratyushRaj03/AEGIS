"""Service computing, persisting, and querying explainable SOC risk assessments."""

from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import func, select

from app.database.database import DatabaseManager
from app.database.models.incident import IncidentEvidenceRecord, IncidentRecord
from app.database.models.investigation import InvestigationRecord
from app.database.models.phase9 import CorrelationLinkRecord
from app.database.models.phase10 import IncidentRiskAssessmentRecord, RuleMatchRecord
from app.risk.scorer import RiskAssessmentResult, RiskScoringEngine


def _safe_json(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


class RiskScoringService:
    """Evaluates, stores, and ranks incidents and investigations transparently."""

    def __init__(self, database: DatabaseManager, weights: dict[str, float] | None = None) -> None:
        self._db = database
        self._engine = RiskScoringEngine(weights=weights)

    def assess_incident(
        self,
        incident_id: int,
        *,
        persist: bool = True,
    ) -> RiskAssessmentResult:
        """Compute explainable risk assessment for an incident from persisted real evidence."""
        with self._db.session_scope() as session:
            inc = session.get(IncidentRecord, incident_id)
            if inc is None:
                raise ValueError(f"Incident #{incident_id} not found.")

            ev_rows = list(
                session.scalars(
                    select(IncidentEvidenceRecord).where(
                        IncidentEvidenceRecord.incident_id == incident_id
                    )
                ).all()
            )
            verified_ev = sum(
                1 for e in ev_rows if getattr(e, "review_status", "unreviewed") == "verified"
            )
            ti_ev = sum(1 for e in ev_rows if e.evidence_type == "threat_intel_match")

            inv = (
                session.get(InvestigationRecord, inc.primary_investigation_id)
                if inc.primary_investigation_id
                else None
            )
            ml_conf = 0.0
            corr_conf = 0.0
            susp_flows = 0
            eval_flows = 0
            missing_cnt = 0
            rule_hits = 0
            corr_links = 0

            if inv is not None:
                eval_flows = int(inv.evaluated_flow_count or 0)
                susp_flows = int(inv.suspicious_flow_count or 0)
                pred_sum = _safe_json(inv.prediction_summary_json, {})
                ml_conf = float(
                    pred_sum.get("max_probability") or pred_sum.get("mean_probability") or 0.0
                )
                if ml_conf == 0.0 and eval_flows > 0:
                    ml_conf = min(0.95, susp_flows / max(1, eval_flows))
                conf_assess = _safe_json(inv.confidence_assessment_json, {})
                corr_conf = float(conf_assess.get("correlation_confidence") or 0.0)
                missing_cnt = len(_safe_json(inv.missing_evidence_json, []))

                rule_hits = int(
                    session.scalar(
                        select(func.count(RuleMatchRecord.id)).where(
                            RuleMatchRecord.investigation_id == inv.id
                        )
                    )
                    or 0
                )
                corr_links = int(
                    session.scalar(
                        select(func.count(CorrelationLinkRecord.id)).where(
                            CorrelationLinkRecord.investigation_id == inv.id
                        )
                    )
                    or 0
                )
                if corr_conf == 0.0 and corr_links > 0:
                    corr_conf = min(0.90, 0.35 + 0.15 * corr_links)

            res = self._engine.compute(
                severity=inc.severity,
                confirmation_state=inc.confirmation_state,
                ml_confidence=ml_conf,
                suspicious_flow_count=susp_flows,
                evaluated_flow_count=eval_flows,
                rule_match_count=rule_hits,
                ioc_match_count=ti_ev,
                correlation_confidence=corr_conf,
                verified_evidence_count=verified_ev,
                total_evidence_count=len(ev_rows),
                recurrence_count=corr_links,
                missing_evidence_count=missing_cnt,
            )

            if persist:
                session.add(
                    IncidentRiskAssessmentRecord(
                        assessment_uid=str(uuid.uuid4()),
                        target_type="incident",
                        target_id=incident_id,
                        scoring_version=res.scoring_version,
                        severity=res.severity,
                        risk_score=res.risk_score,
                        ml_confidence=res.ml_confidence,
                        correlation_confidence=res.correlation_confidence,
                        confirmation_state=res.confirmation_state,
                        weights_json=json.dumps(res.weights),
                        contributing_factors_json=json.dumps(res.contributing_factors),
                        uncertainty_notes_json=json.dumps(res.uncertainty_notes),
                    )
                )
            return res

    def assess_investigation(
        self,
        investigation_id: int,
        *,
        persist: bool = True,
    ) -> RiskAssessmentResult:
        """Compute explainable risk assessment for a completed or active investigation."""
        with self._db.session_scope() as session:
            inv = session.get(InvestigationRecord, investigation_id)
            if inv is None:
                raise ValueError(f"Investigation #{investigation_id} not found.")

            pred_sum = _safe_json(inv.prediction_summary_json, {})
            conf_assess = _safe_json(inv.confidence_assessment_json, {})
            ep = _safe_json(inv.epistemic_sections_json, {})
            ml_conf = float(pred_sum.get("max_probability") or 0.0)
            eval_flows = int(inv.evaluated_flow_count or 0)
            susp_flows = int(inv.suspicious_flow_count or 0)
            if ml_conf == 0.0 and eval_flows > 0 and susp_flows > 0:
                ml_conf = min(0.95, 0.50 + 0.45 * (susp_flows / max(1, eval_flows)))
            corr_conf = float(conf_assess.get("correlation_confidence") or 0.0)
            ti_cnt = len(ep.get("threat_intelligence_matches") or [])
            missing_cnt = len(_safe_json(inv.missing_evidence_json, []))

            rule_hits = int(
                session.scalar(
                    select(func.count(RuleMatchRecord.id)).where(
                        RuleMatchRecord.investigation_id == investigation_id
                    )
                )
                or 0
            )
            corr_links = int(
                session.scalar(
                    select(func.count(CorrelationLinkRecord.id)).where(
                        CorrelationLinkRecord.investigation_id == investigation_id
                    )
                )
                or 0
            )
            if corr_conf == 0.0 and corr_links > 0:
                corr_conf = min(0.90, 0.35 + 0.15 * corr_links)

            derived_sev = "Low"
            if ti_cnt > 0 or susp_flows >= 5 or rule_hits >= 2:
                derived_sev = "High"
            elif susp_flows > 0 or rule_hits > 0:
                derived_sev = "Medium"

            res = self._engine.compute(
                severity=derived_sev,
                confirmation_state="Suspected"
                if (susp_flows > 0 or rule_hits > 0 or ti_cnt > 0)
                else "Unconfirmed",
                ml_confidence=ml_conf,
                suspicious_flow_count=susp_flows,
                evaluated_flow_count=eval_flows,
                rule_match_count=rule_hits,
                ioc_match_count=ti_cnt,
                correlation_confidence=corr_conf,
                verified_evidence_count=0,
                total_evidence_count=len(ep.get("verified_facts") or []),
                recurrence_count=corr_links,
                missing_evidence_count=missing_cnt,
            )

            if persist:
                session.add(
                    IncidentRiskAssessmentRecord(
                        assessment_uid=str(uuid.uuid4()),
                        target_type="investigation",
                        target_id=investigation_id,
                        scoring_version=res.scoring_version,
                        severity=res.severity,
                        risk_score=res.risk_score,
                        ml_confidence=res.ml_confidence,
                        correlation_confidence=res.correlation_confidence,
                        confirmation_state=res.confirmation_state,
                        weights_json=json.dumps(res.weights),
                        contributing_factors_json=json.dumps(res.contributing_factors),
                        uncertainty_notes_json=json.dumps(res.uncertainty_notes),
                    )
                )
            return res

    def prioritize_incidents(self, limit: int = 25) -> list[dict[str, Any]]:
        """Rank open/recent incidents cleanly by explainable risk score descending."""
        with self._db.session_scope() as session:
            incidents = list(
                session.scalars(
                    select(IncidentRecord).order_by(IncidentRecord.id.desc()).limit(limit)
                ).all()
            )
        ranked: list[dict[str, Any]] = []
        for inc in incidents:
            res = self.assess_incident(inc.id, persist=False)
            ranked.append(
                {
                    "incident_id": inc.id,
                    "incident_uid": inc.incident_uid,
                    "title": inc.title,
                    "status": inc.status,
                    "severity": res.severity,
                    "risk_score": res.risk_score,
                    "ml_confidence": res.ml_confidence,
                    "correlation_confidence": res.correlation_confidence,
                    "confirmation_state": inc.confirmation_state,
                }
            )
        ranked.sort(key=lambda r: float(r["risk_score"]), reverse=True)
        return ranked

    def get_risk_trends(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return historical persisted risk score series oldest-to-newest for charts."""
        with self._db.session_scope() as session:
            rows = list(
                session.scalars(
                    select(IncidentRiskAssessmentRecord)
                    .order_by(IncidentRiskAssessmentRecord.id.desc())
                    .limit(limit)
                ).all()
            )
        rows.reverse()
        return [
            {
                "id": r.id,
                "target": f"{r.target_type}:{r.target_id}",
                "risk_score": float(r.risk_score),
                "severity": r.severity,
                "confirmation_state": r.confirmation_state,
                "assessed_at": r.assessed_at.strftime("%m-%d %H:%M") if r.assessed_at else "",
            }
            for r in rows
        ]
