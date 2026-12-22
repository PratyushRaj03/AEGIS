"""Pydantic contracts for Phase 5 LangGraph coordinated cybersecurity investigations."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

RequestType = Literal[
    "full_investigation",
    "network_triage",
    "ml_threat_audit",
    "log_audit",
    "ioc_enrichment",
    "custom",
]

OrchestrationAgentId = Literal[
    "ml_inference",
    "network_monitoring",
    "threat_detection",
    "log_analysis",
    "threat_intelligence",
    "investigation",
    "incident_response",
]


_VALID_AGENT_IDS = frozenset(
    {
        "ml_inference",
        "network_monitoring",
        "threat_detection",
        "log_analysis",
        "threat_intelligence",
        "investigation",
        "incident_response",
    }
)


class InvestigationRequest(BaseModel):
    """Validated user or service request initiating a LangGraph investigation."""

    title: str = Field(default="Coordinated Threat Investigation", min_length=1, max_length=160)
    request_type: RequestType = "full_investigation"
    focus_indicator: str = Field(default="", max_length=255)
    indicators: list[str] = Field(default_factory=list)
    capture_id: int | None = Field(default=None, ge=1)
    model_id: int | None = Field(default=None, ge=1)
    force_ml_re_evaluate: bool = False
    flow_limit: int = Field(default=200, ge=1, le=2000)
    selected_agents: list[OrchestrationAgentId] | None = None
    max_steps: int = Field(default=12, ge=3, le=25)
    timeout_sec: int = Field(default=60, ge=5, le=600)
    allow_second_pass: bool = True
    use_llm: bool = False
    llm_model: str | None = None
    agent_parameters: dict[str, dict[str, Any]] = Field(default_factory=dict)
    trigger_source: str = Field(default="manual_ui", min_length=1, max_length=32)

    @field_validator("title", "focus_indicator", mode="before")
    @classmethod
    def _strip_text(cls, value: Any) -> str:
        return str(value or "").strip()

    @field_validator("indicators", mode="before")
    @classmethod
    def _clean_indicators(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("indicators must be a list of strings.")
        cleaned = [str(x).strip() for x in value if str(x).strip()]
        if len(cleaned) > 100:
            raise ValueError("indicators list cannot exceed 100 items.")
        for item in cleaned:
            if len(item) > 255:
                raise ValueError("Each indicator must be <= 255 characters.")
        return cleaned

    @field_validator("agent_parameters")
    @classmethod
    def _validate_agent_params(cls, value: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        unknown = [k for k in value if k not in _VALID_AGENT_IDS]
        if unknown:
            raise ValueError(f"Unsupported agent_parameters key(s): {', '.join(unknown)}.")
        if len(json.dumps(value, default=str)) > 32_768:
            raise ValueError("agent_parameters payload exceeds 32 KB limit.")
        ti_params = value.get("threat_intelligence")
        if isinstance(ti_params, dict) and "indicators" in ti_params:
            cls._clean_indicators(ti_params.get("indicators"))
        return value


class SupervisorDecision(BaseModel):
    """Structured routing decision emitted by the LangGraph supervisor node."""

    step: int
    chosen_node: str
    rationale: str
    available_signals: dict[str, Any] = Field(default_factory=dict)


class ExecutionStepRecord(BaseModel):
    """Execution telemetry for one agent step inside the LangGraph pipeline."""

    step: int
    node: str
    agent_id: str | None = None
    status: str
    duration_sec: float = 0.0
    findings_count: int = 0
    evidence_count: int = 0
    summary: str = ""
    error_message: str | None = None


class ConsolidatedInvestigationResult(BaseModel):
    """Final output artifact returned by the LangGraph InvestigationOrchestrator."""

    investigation_uid: str
    status: str
    title: str
    request_type: str
    steps_executed: int
    max_steps: int
    available_context: dict[str, Any] = Field(default_factory=dict)
    execution_sequence: list[ExecutionStepRecord] = Field(default_factory=list)
    supervisor_decisions: list[SupervisorDecision] = Field(default_factory=list)
    agent_results: dict[str, dict[str, Any]] = Field(default_factory=dict)
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list)
    correlated_findings: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[dict[str, Any]] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    model_id: int | None = None
    model_name: str | None = None
    model_version: str | None = None
    selected_model: dict[str, Any] = Field(default_factory=dict)
    evaluated_flow_count: int = 0
    suspicious_flow_count: int = 0
    prediction_summary: dict[str, Any] = Field(default_factory=dict)
    correlated_entities: list[dict[str, Any]] = Field(default_factory=list)
    confidence_assessment: dict[str, Any] = Field(default_factory=dict)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    epistemic_sections: dict[str, Any] = Field(default_factory=dict)
    consolidated_summary: str
    llm_used: bool = False
    llm_model: str | None = None
    warnings: list[str] = Field(default_factory=list)
    error_message: str | None = None
    started_at: str
    completed_at: str
    duration_sec: float = 0.0
