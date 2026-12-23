"""Transparent, configurable 0-100 risk prioritization engine for SOC cases."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DEFAULT_RISK_WEIGHTS: dict[str, float] = {
    "severity": 0.20,
    "ml_evidence": 0.20,
    "rule_matches": 0.15,
    "ioc_matches": 0.15,
    "correlation_strength": 0.15,
    "evidence_quality": 0.10,
    "recurrence_context": 0.05,
}

_SEVERITY_BASE: dict[str, float] = {
    "Critical": 1.00,
    "High": 0.80,
    "Medium": 0.55,
    "Low": 0.30,
    "Informational": 0.10,
}


@dataclass(slots=True)
class RiskFactorContribution:
    """Single interpretable term inside an overall 0-100 SOC risk score."""

    factor: str
    normalized_input: float
    weight: float
    weighted_points: float
    rationale: str


@dataclass(slots=True)
class RiskAssessmentResult:
    """Complete risk calculation keeping risk, severity, confidence, and confirmation distinct."""

    scoring_version: str
    severity: str
    risk_score: float
    ml_confidence: float
    correlation_confidence: float
    confirmation_state: str
    weights: dict[str, float]
    contributing_factors: list[dict[str, Any]] = field(default_factory=list)
    uncertainty_notes: list[str] = field(default_factory=list)


class RiskScoringEngine:
    """Computes bounded, explainable 0-100 priority scores with explicit uncertainty penalties."""

    SCORING_VERSION = "aegis.risk.v1"

    def __init__(self, weights: dict[str, float] | None = None) -> None:
        raw = dict(DEFAULT_RISK_WEIGHTS)
        if weights:
            for k, v in weights.items():
                if k in raw and float(v) >= 0:
                    raw[k] = float(v)
        total_w = sum(raw.values())
        if total_w <= 0:
            raw = dict(DEFAULT_RISK_WEIGHTS)
            total_w = sum(raw.values())
        self.weights = {k: round(v / total_w, 4) for k, v in raw.items()}

    def compute(
        self,
        *,
        severity: str,
        confirmation_state: str,
        ml_confidence: float = 0.0,
        suspicious_flow_count: int = 0,
        evaluated_flow_count: int = 0,
        rule_match_count: int = 0,
        ioc_match_count: int = 0,
        correlation_confidence: float = 0.0,
        verified_evidence_count: int = 0,
        total_evidence_count: int = 0,
        recurrence_count: int = 0,
        asset_criticality: float = 0.5,
        missing_evidence_count: int = 0,
        uncertainty_notes: list[str] | None = None,
    ) -> RiskAssessmentResult:
        """Compute risk_score while keeping severity, ML, correlation, and confirmation separate."""
        sev_clean = severity if severity in _SEVERITY_BASE else "Medium"
        ml_conf = max(0.0, min(1.0, float(ml_confidence or 0.0)))
        corr_conf = max(0.0, min(1.0, float(correlation_confidence or 0.0)))
        notes = list(uncertainty_notes or [])

        # Normalized component intensities in [0.0, 1.0]
        sev_norm = _SEVERITY_BASE[sev_clean]

        if evaluated_flow_count > 0:
            susp_ratio = min(1.0, suspicious_flow_count / max(1, min(evaluated_flow_count, 50)))
            ml_norm = (
                max(ml_conf, 0.7 * ml_conf + 0.3 * susp_ratio)
                if suspicious_flow_count > 0
                else 0.1 * ml_conf
            )
        else:
            ml_norm = ml_conf * 0.5
            if ml_conf == 0.0:
                notes.append("No ML prediction signal linked to target; ML risk contribution is 0.")

        rule_norm = min(1.0, rule_match_count / 3.0)
        ioc_norm = min(1.0, ioc_match_count / 2.0)
        corr_norm = corr_conf
        if corr_conf == 0.0:
            notes.append(
                "No multi-signal correlation links confirmed yet; correlation confidence is 0."
            )

        if total_evidence_count > 0:
            ver_ratio = verified_evidence_count / total_evidence_count
            qual_norm = min(1.0, 0.4 + 0.6 * ver_ratio)
        else:
            qual_norm = 0.0
            notes.append(
                "No persisted evidence artifacts attached; evidence quality component is 0."
            )

        rec_norm = min(
            1.0,
            (0.6 * min(1.0, recurrence_count / 3.0))
            + (0.4 * max(0.0, min(1.0, asset_criticality))),
        )

        component_inputs = [
            ("severity", sev_norm, f"Declared severity tier '{sev_clean}' ({sev_norm:.2f})"),
            (
                "ml_evidence",
                ml_norm,
                f"ML probability/volume signal (ml_conf={ml_conf:.2f}, "
                f"suspicious={suspicious_flow_count}/{evaluated_flow_count})",
            ),
            (
                "rule_matches",
                rule_norm,
                f"{rule_match_count} deterministic rule match(es) observed",
            ),
            ("ioc_matches", ioc_norm, f"{ioc_match_count} threat intelligence IOC match(es)"),
            (
                "correlation_strength",
                corr_norm,
                f"Cross-signal correlation strength ({corr_conf:.2f})",
            ),
            (
                "evidence_quality",
                qual_norm,
                f"Evidence completeness ({verified_evidence_count}/"
                f"{total_evidence_count} reviewed/verified)",
            ),
            (
                "recurrence_context",
                rec_norm,
                f"Recurrence count={recurrence_count}, asset_context={asset_criticality:.2f}",
            ),
        ]

        factors: list[dict[str, Any]] = []
        raw_points = 0.0
        for name, norm_val, rationale in component_inputs:
            w = self.weights[name]
            pts = round(norm_val * w * 100.0, 2)
            raw_points += pts
            factors.append(
                {
                    "factor": name,
                    "normalized_input": round(norm_val, 3),
                    "weight": w,
                    "weighted_points": pts,
                    "rationale": rationale,
                }
            )

        # Transparent uncertainty penalty when key prerequisites are missing or state is Suspected
        penalty = 0.0
        if missing_evidence_count > 0:
            gap_pen = min(10.0, float(missing_evidence_count) * 2.5)
            penalty += gap_pen
            notes.append(
                f"Applied -{gap_pen:.1f} uncertainty adjustment for "
                f"{missing_evidence_count} missing evidence gap(s)."
            )
        if confirmation_state in {"Suspected", "Unconfirmed"} and raw_points > 15.0:
            penalty += 5.0
            notes.append(
                "Applied -5.0 penalty because confirmation_state remains unconfirmed/suspected."
            )
        if confirmation_state == "False Positive":
            penalty = max(penalty, raw_points * 0.75)
            notes.append("Reduced risk score by 75% because analyst marked case False Positive.")

        if penalty > 0:
            factors.append(
                {
                    "factor": "uncertainty_adjustment",
                    "normalized_input": -1.0,
                    "weight": 1.0,
                    "weighted_points": -round(penalty, 2),
                    "rationale": (
                        "Explicit penalty for unverified/missing evidence or false-positive status"
                    ),
                }
            )

        final_score = round(max(0.0, min(100.0, raw_points - penalty)), 1)
        return RiskAssessmentResult(
            scoring_version=self.SCORING_VERSION,
            severity=sev_clean,
            risk_score=final_score,
            ml_confidence=round(ml_conf, 3),
            correlation_confidence=round(corr_conf, 3),
            confirmation_state=confirmation_state,
            weights=dict(self.weights),
            contributing_factors=factors,
            uncertainty_notes=notes,
        )
