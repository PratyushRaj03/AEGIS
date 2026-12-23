"""Typed LangGraph investigation state definition."""

from __future__ import annotations

from typing import Any, TypedDict


class InvestigationState(TypedDict, total=False):
    """Mutable typed graph state passed across LangGraph supervisor and agent nodes."""

    investigation_uid: str
    request: dict[str, Any]
    available_context: dict[str, Any]

    # Routing & loop/timeout governance
    next_node: str
    step_count: int
    max_steps: int
    started_monotonic: float
    timeout_sec: int
    second_pass_requested: bool
    checked_indicators: list[str]
    discovered_indicators: list[str]
    followup_indicators: list[str]
    executed_agents: list[str]
    skipped_agents: list[str]

    # Auditable traces & accumulated outputs
    supervisor_decisions: list[dict[str, Any]]
    execution_sequence: list[dict[str, Any]]
    agent_results: dict[str, dict[str, Any]]
    raw_findings: list[dict[str, Any]]
    evidence_refs: list[dict[str, Any]]
    correlated_findings: list[dict[str, Any]]
    recommendations: list[dict[str, Any]]
    missing_evidence: list[str]

    # Phase 6 ML integration & explainable result structures
    ml_completed: bool
    selected_model: dict[str, Any]
    evaluated_flow_count: int
    suspicious_flow_count: int
    prediction_summary: dict[str, Any]
    correlated_entities: list[dict[str, Any]]
    confidence_assessment: dict[str, Any]
    timeline: list[dict[str, Any]]
    epistemic_sections: dict[str, Any]
    shared_blackboard: dict[str, Any]
    contradictions: list[dict[str, Any]]

    # Final outcome & metadata
    status: str
    consolidated_summary: str
    llm_used: bool
    llm_model: str | None
    warnings: list[str]
    error_message: str | None
