"""Structured Pydantic schemas for AEGIS Phase 4 individual defensive AI agents."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

AgentStatus = Literal["idle", "running", "completed", "failed", "cancelled", "degraded"]
ExecutionMode = Literal["deterministic_fallback", "ollama_hybrid"]
SeverityLevel = Literal["info", "low", "medium", "high", "critical"]


class EvidenceItem(BaseModel):
    """Atomic traceable evidence artifact supporting an agent finding or conclusion."""

    evidence_id: str = Field(min_length=1, max_length=64)
    source_type: str = Field(min_length=1, max_length=64)
    source_id: str | int | None = None
    summary: str = Field(min_length=1, max_length=512)
    timestamp: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class AgentFinding(BaseModel):
    """Structured security finding produced by an individual defensive AI agent."""

    finding_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    severity: SeverityLevel
    confidence: float = Field(ge=0.0, le=1.0)
    category: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1)
    reasoning: str = Field(min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    recommended_next_step: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentInput(BaseModel):
    """Normalized execution request passed to an individual AEGIS security agent."""

    agent_id: str = Field(min_length=1, max_length=64)
    parameters: dict[str, Any] = Field(default_factory=dict)
    use_llm: bool = False
    llm_model: str | None = None
    context_data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("agent_id", mode="before")
    @classmethod
    def _clean_agent_id(cls, value: str) -> str:
        cleaned = str(value or "").strip()
        if not cleaned:
            raise ValueError("agent_id cannot be empty.")
        return cleaned

    @field_validator("parameters")
    @classmethod
    def _bound_parameters_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(value, default=str).encode("utf-8", errors="ignore")
        if len(encoded) > 65_536:
            raise ValueError("Agent parameters exceed 64 KB safety limit.")
        return value

    @field_validator("context_data")
    @classmethod
    def _bound_context_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(value, default=str).encode("utf-8", errors="ignore")
        if len(encoded) > 2_097_152:
            raise ValueError("Agent context_data exceeds 2 MB safety limit.")
        return value


class AgentMetadata(BaseModel):
    """Static descriptor defining an individual defensive agent's capabilities and contract."""

    agent_id: str
    name: str
    role: str
    description: str
    data_sources: tuple[str, ...]
    default_parameters: dict[str, Any] = Field(default_factory=dict)
    supports_llm: bool = True
    defensive_policy: str = (
        "READ-ONLY / ADVISORY ONLY — Zero automated blocking or offensive actions."
    )


class AgentResult(BaseModel):
    """Standardized output envelope returned by every AEGIS security agent."""

    agent_id: str
    agent_name: str
    status: AgentStatus
    execution_mode: ExecutionMode
    llm_used: bool = False
    llm_model: str | None = None
    llm_status_note: str = ""
    summary: str
    findings: list[AgentFinding] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    reasoning_steps: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    error_message: str | None = None
    started_at: str
    completed_at: str
    duration_sec: float = Field(ge=0.0, default=0.0)
