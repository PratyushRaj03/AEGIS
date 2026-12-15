"""Pydantic validation contracts for Phase 7 Incident Management & Evidence Registry."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

IncidentSeverity = Literal["Critical", "High", "Medium", "Low", "Informational"]
IncidentStatus = Literal["New", "Investigating", "Contained", "Resolved", "Closed"]
ConfirmationState = Literal["Suspected", "Confirmed"]
NoteType = Literal["analyst_note", "conclusion", "action_log"]
EvidenceType = Literal[
    "ml_prediction",
    "network_flow",
    "agent_finding",
    "log_record",
    "threat_intel_match",
    "timeline_event",
    "verified_fact",
    "analyst_note",
]
EpistemicTier = Literal[
    "ml_predictions",
    "agent_interpretations",
    "threat_intelligence_matches",
    "verified_facts",
    "analyst_conclusions",
    "defensive_recommendations",
]

EPISTEMIC_TIER_LABELS: dict[str, str] = {
    "ml_predictions": "1. ML Predictions (Unverified Statistical / Outlier Signals)",
    "agent_interpretations": "2. Agent Interpretations",
    "threat_intelligence_matches": "3. Threat Intelligence Matches",
    "verified_facts": "4. Verified Local Facts",
    "analyst_conclusions": "5. Analyst Notes & Conclusions",
    "defensive_recommendations": "6. Defensive Recommendations (Advisory Only)",
}


def _strip_required(value: object, *, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{label} cannot be empty.")
    return text


class IncidentCreateRequest(BaseModel):
    """Manual analyst incident creation contract."""

    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(default="", max_length=8000)
    category: str = Field(default="Security Investigation", min_length=1, max_length=80)
    severity: IncidentSeverity = "Medium"
    confirmation_state: ConfirmationState = "Suspected"
    assigned_analyst: str = Field(default="Local Analyst", min_length=1, max_length=128)

    @field_validator("title", "category", "assigned_analyst", mode="before")
    @classmethod
    def _clean_required(cls, value: object, info) -> str:
        return _strip_required(value, label=str(info.field_name))

    @field_validator("description", mode="before")
    @classmethod
    def _clean_desc(cls, value: object) -> str:
        return str(value or "").strip()


class IncidentFromInvestigationRequest(BaseModel):
    """Create or populate a suspected incident cleanly from an InvestigationRecord."""

    investigation_id: int = Field(..., ge=1)
    title: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    category: str | None = Field(default=None, max_length=80)
    severity: IncidentSeverity | None = None
    assigned_analyst: str = Field(default="Local Analyst", min_length=1, max_length=128)

    @field_validator("assigned_analyst", mode="before")
    @classmethod
    def _clean_analyst(cls, value: object) -> str:
        return _strip_required(value, label="assigned_analyst")


class IncidentUpdateRequest(BaseModel):
    """Validated lifecycle update for status, severity, confirmation, and assignment."""

    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    category: str | None = Field(default=None, min_length=1, max_length=80)
    severity: IncidentSeverity | None = None
    status: IncidentStatus | None = None
    confirmation_state: ConfirmationState | None = None
    assigned_analyst: str | None = Field(default=None, min_length=1, max_length=128)
    reason: str = Field(default="", max_length=500)


class IncidentNoteRequest(BaseModel):
    """Validated analyst note, conclusion, or documented action entry."""

    note_type: NoteType = "analyst_note"
    author: str = Field(default="Local Analyst", min_length=1, max_length=128)
    content: str = Field(..., min_length=1, max_length=8000)
    referenced_evidence_uids: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("author", "content", mode="before")
    @classmethod
    def _clean_text(cls, value: object, info) -> str:
        return _strip_required(value, label=str(info.field_name))


class ManualEvidenceRequest(BaseModel):
    """Analyst-submitted evidence annotation attached cleanly without altering source data."""

    evidence_type: EvidenceType = "analyst_note"
    epistemic_tier: EpistemicTier = "analyst_conclusions"
    source_reference: str = Field(..., min_length=1, max_length=160)
    description: str = Field(..., min_length=1, max_length=4000)
    payload: dict = Field(default_factory=dict)

    @field_validator("source_reference", "description", mode="before")
    @classmethod
    def _clean_req(cls, value: object, info) -> str:
        return _strip_required(value, label=str(info.field_name))
