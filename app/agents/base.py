"""Abstract base class and shared execution contract for AEGIS security agents."""

from __future__ import annotations

import math
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import Event
from typing import Any

from app.agents.llm_client import OllamaClient
from app.agents.schemas import (
    AgentFinding,
    AgentInput,
    AgentMetadata,
    AgentResult,
    EvidenceItem,
)
from app.config.logging_config import get_logger
from app.core.exceptions import AgentError, LLMUnavailableError, WorkerCancelledError

logger = get_logger("agents.base")

ProgressCallback = Callable[[int, str], None]


@dataclass(slots=True)
class AgentDraftOutput:
    """Mutable working state returned by concrete agent analysis implementations."""

    summary: str
    findings: list[AgentFinding] = field(default_factory=list)
    evidence: list[EvidenceItem] = field(default_factory=list)
    reasoning_steps: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


class BaseSecurityAgent(ABC):
    """Common execution, cancellation, validation, and LLM fallback contract."""

    def __init__(self, *, llm_client: OllamaClient | None = None) -> None:
        self._llm_client = llm_client

    @property
    @abstractmethod
    def metadata(self) -> AgentMetadata:
        """Return static descriptor describing agent role, inputs, and policy."""

    def run(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentResult:
        """Validate input, run deterministic analysis, optionally synthesize via Ollama."""
        started_dt = datetime.now(UTC)
        t0 = time.perf_counter()

        try:
            self._check_cancelled(cancel_event)
            if agent_input.agent_id != self.metadata.agent_id:
                raise AgentError(
                    f"Input agent_id '{agent_input.agent_id}' does not match "
                    f"agent '{self.metadata.agent_id}'."
                )

            if progress_callback:
                progress_callback(10, f"[{self.metadata.name}] Validating inputs...")
            self._validate_parameters(agent_input.parameters)
            self._check_cancelled(cancel_event)

            draft = self._analyze(
                agent_input,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )
            self._check_cancelled(cancel_event)

            execution_mode = "deterministic_fallback"
            llm_used = False
            llm_model_used: str | None = None
            llm_note = "Executed deterministically using local rules & structured telemetry."

            if agent_input.use_llm and self.metadata.supports_llm:
                if progress_callback:
                    progress_callback(
                        88, f"[{self.metadata.name}] Checking optional local Ollama..."
                    )
                execution_mode, llm_used, llm_model_used, llm_note, llm_text = (
                    self._try_llm_synthesis(
                        draft,
                        model=agent_input.llm_model,
                        cancel_event=cancel_event,
                    )
                )
                if llm_used and llm_text:
                    draft.reasoning_steps.append(
                        f"Optional Ollama ({llm_model_used}) grounded narrative "
                        "generated from verified evidence."
                    )
                    draft.summary = (
                        f"{draft.summary}\n\nLocal LLM Synthesis ({llm_model_used}): {llm_text}"
                    )

            self._check_cancelled(cancel_event)
            if progress_callback:
                progress_callback(100, f"[{self.metadata.name}] Analysis complete.")

            completed_dt = datetime.now(UTC)
            duration = round(max(0.0, time.perf_counter() - t0), 4)
            return AgentResult(
                agent_id=self.metadata.agent_id,
                agent_name=self.metadata.name,
                status="completed",
                execution_mode=execution_mode,
                llm_used=llm_used,
                llm_model=llm_model_used,
                llm_status_note=llm_note,
                summary=draft.summary,
                findings=draft.findings,
                evidence=draft.evidence,
                reasoning_steps=draft.reasoning_steps,
                metrics=draft.metrics,
                warnings=draft.warnings,
                error_message=None,
                started_at=started_dt.isoformat(timespec="seconds"),
                completed_at=completed_dt.isoformat(timespec="seconds"),
                duration_sec=duration,
            )
        except WorkerCancelledError:
            raise
        except AgentError:
            raise
        except Exception as exc:
            logger.exception("Agent '%s' execution failed unexpectedly", self.metadata.agent_id)
            raise AgentError(f"{self.metadata.name} failed: {exc}") from exc

    def _try_llm_synthesis(
        self,
        draft: AgentDraftOutput,
        *,
        model: str | None = None,
        cancel_event: Event | None = None,
    ) -> tuple[str, bool, str | None, str, str]:
        self._check_cancelled(cancel_event)
        if self._llm_client is None:
            note = "Ollama client not configured; deterministic fallback preserved."
            draft.warnings.append(note)
            return "deterministic_fallback", False, None, note, ""

        health = self._llm_client.check_health()
        self._check_cancelled(cancel_event)
        if not health.available:
            note = f"{health.detail} Returned deterministic analysis only."
            draft.warnings.append(note)
            return "deterministic_fallback", False, None, note, ""

        target_model = (model or self._llm_client.default_model).strip()
        if health.models and target_model not in health.models:
            # Prefer exact base match if user wrote 'llama3.2' and Ollama reports 'llama3.2:latest'
            prefix_match = next(
                (m for m in health.models if m.split(":", 1)[0] == target_model),
                None,
            )
            if prefix_match is not None:
                target_model = prefix_match
            else:
                note = (
                    f"Requested Ollama model '{target_model}' not found locally "
                    f"(available: {', '.join(health.models[:5])}); "
                    "deterministic fallback preserved."
                )
                draft.warnings.append(note)
                return "deterministic_fallback", False, None, note, ""

        payload = {
            "summary": draft.summary,
            "metrics": draft.metrics,
            "findings": [f.model_dump() for f in draft.findings[:8]],
            "evidence_count": len(draft.evidence),
        }
        try:
            text = self._llm_client.synthesize_analysis(
                agent_name=self.metadata.name,
                structured_payload=payload,
                model=target_model,
            )
            self._check_cancelled(cancel_event)
            return (
                "ollama_hybrid",
                True,
                target_model,
                f"Local Ollama ({target_model}) grounded synthesis applied.",
                text,
            )
        except LLMUnavailableError as exc:
            note = f"{exc}; deterministic fallback preserved."
            draft.warnings.append(note)
            return "deterministic_fallback", False, None, note, ""

    @staticmethod
    def _check_cancelled(cancel_event: Event | None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Agent execution cancelled by analyst.")

    @staticmethod
    def _parse_int_param(
        parameters: dict[str, Any],
        key: str,
        default: int,
        *,
        min_val: int | None = None,
        max_val: int | None = None,
    ) -> int:
        val = parameters.get(key, default)
        if val is None:
            return default
        if isinstance(val, (bool, float)):
            raise AgentError(f"Parameter '{key}' must be an integer, got {type(val).__name__}.")
        try:
            parsed = int(val)
        except (TypeError, ValueError) as exc:
            raise AgentError(f"Parameter '{key}' must be a valid integer.") from exc
        if min_val is not None and parsed < min_val:
            raise AgentError(f"Parameter '{key}' must be >= {min_val}.")
        if max_val is not None and parsed > max_val:
            raise AgentError(f"Parameter '{key}' must be <= {max_val}.")
        return parsed

    @staticmethod
    def _parse_float_param(
        parameters: dict[str, Any],
        key: str,
        default: float,
        *,
        min_val: float | None = None,
        max_val: float | None = None,
        exclusive_min: float | None = None,
    ) -> float:
        val = parameters.get(key, default)
        if val is None:
            return default
        if isinstance(val, bool):
            raise AgentError(f"Parameter '{key}' must be numeric, got bool.")
        try:
            parsed = float(val)
        except (TypeError, ValueError) as exc:
            raise AgentError(f"Parameter '{key}' must be numeric.") from exc
        if not math.isfinite(parsed):
            raise AgentError(f"Parameter '{key}' must be a finite number.")
        if exclusive_min is not None and parsed <= exclusive_min:
            raise AgentError(f"Parameter '{key}' must be > {exclusive_min}.")
        if min_val is not None and parsed < min_val:
            raise AgentError(f"Parameter '{key}' must be >= {min_val}.")
        if max_val is not None and parsed > max_val:
            raise AgentError(f"Parameter '{key}' must be <= {max_val}.")
        return parsed

    @staticmethod
    def _parse_bool_param(parameters: dict[str, Any], key: str, default: bool) -> bool:
        val = parameters.get(key, default)
        if val is None:
            return default
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return bool(val)
        if isinstance(val, str):
            norm = val.strip().lower()
            if norm in {"1", "true", "yes", "on"}:
                return True
            if norm in {"0", "false", "no", "off", ""}:
                return False
        raise AgentError(f"Parameter '{key}' must be a boolean.")

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:  # noqa: B027
        """Validate optional runtime parameters; override in concrete agents."""

    @abstractmethod
    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        """Perform concrete read-only defensive analysis over local AEGIS data."""
