"""Optional local Ollama HTTP client with safe timeout and unavailable handling."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from app.config.logging_config import get_logger, redact_sensitive_text
from app.core.exceptions import LLMUnavailableError

logger = get_logger("agents.llm")
_MAX_HTTP_RESPONSE_BYTES = 1_048_576

_DEFENSIVE_SYSTEM_GUARD = (
    "You are a defensive cybersecurity analyst assistant inside AEGIS. "
    "Summarize ONLY the verified structured findings and evidence supplied below. "
    "Never invent unverified IP addresses, attack detections, or IOCs, and never suggest "
    "offensive exploitation, auto-blocking without human approval, or destructive actions."
)


@dataclass(frozen=True, slots=True)
class OllamaHealthStatus:
    """Represents reachability and locally loaded models from an Ollama server."""

    available: bool
    base_url: str
    models: tuple[str, ...]
    detail: str


class OllamaClient:
    """Lightweight stdlib HTTP adapter for optional local Ollama inference."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:11434",
        default_model: str = "llama3.2",
        timeout_sec: int = 15,
    ) -> None:
        self.base_url = self._validate_base_url(base_url)
        self.default_model = default_model.strip() or "llama3.2"
        self.timeout_sec = max(2, min(120, int(timeout_sec)))

    @staticmethod
    def _validate_base_url(raw_url: str) -> str:
        parsed = urlparse(raw_url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Invalid Ollama base URL '{raw_url}': expected http(s)://host:port.")
        return raw_url.strip().rstrip("/")

    @staticmethod
    def _read_bounded_json(resp: Any) -> Any:
        raw = resp.read(_MAX_HTTP_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_HTTP_RESPONSE_BYTES:
            raise LLMUnavailableError("Ollama response exceeded 1 MB safety limit.")
        return json.loads(raw.decode("utf-8", errors="replace"))

    def check_health(self) -> OllamaHealthStatus:
        """Probe /api/tags to verify whether a local Ollama instance and models exist."""
        url = f"{self.base_url}/api/tags"
        req = Request(url, headers={"Accept": "application/json"}, method="GET")
        try:
            with urlopen(req, timeout=min(self.timeout_sec, 4)) as resp:  # noqa: S310
                payload = self._read_bounded_json(resp)
        except (
            URLError,
            HTTPError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
            LLMUnavailableError,
        ) as exc:
            return OllamaHealthStatus(
                available=False,
                base_url=self.base_url,
                models=(),
                detail=(
                    f"Local Ollama unavailable ({exc.__class__.__name__}). "
                    "Deterministic fallback active."
                ),
            )

        models_raw = payload.get("models") if isinstance(payload, dict) else []
        model_names: list[str] = []
        if isinstance(models_raw, list):
            for entry in models_raw:
                if isinstance(entry, dict) and entry.get("name"):
                    model_names.append(str(entry["name"]))
        return OllamaHealthStatus(
            available=True,
            base_url=self.base_url,
            models=tuple(model_names),
            detail=(
                f"Ollama ready at {self.base_url} ({len(model_names)} model(s) loaded)."
                if model_names
                else f"Ollama reachable at {self.base_url}, but 0 models pulled locally."
            ),
        )

    def synthesize_analysis(
        self,
        *,
        agent_name: str,
        structured_payload: dict[str, Any],
        model: str | None = None,
    ) -> str:
        """Request a concise grounded analyst narrative from local Ollama."""
        target_model = (model or self.default_model).strip()
        if not target_model:
            raise LLMUnavailableError("No Ollama model specified for local LLM synthesis.")

        prompt = (
            f"Agent: {agent_name}\n"
            "Verified Structured Telemetry & Evidence JSON:\n"
            f"{json.dumps(structured_payload, indent=2, default=str)[:6000]}\n\n"
            "Write a concise 2-4 sentence defensive summary grounded strictly in the JSON above."
        )
        body = json.dumps(
            {
                "model": target_model,
                "system": _DEFENSIVE_SYSTEM_GUARD,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.1},
            }
        ).encode("utf-8")

        req = Request(
            f"{self.base_url}/api/generate",
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urlopen(req, timeout=self.timeout_sec) as resp:  # noqa: S310
                parsed = self._read_bounded_json(resp)
        except (
            URLError,
            HTTPError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
            LLMUnavailableError,
        ) as exc:
            safe_err = redact_sensitive_text(str(exc))
            logger.warning("Ollama synthesis unavailable for %s: %s", agent_name, safe_err)
            raise LLMUnavailableError(f"Ollama request failed: {safe_err}") from exc

        if not isinstance(parsed, dict) or not str(parsed.get("response", "")).strip():
            raise LLMUnavailableError("Ollama returned an empty or malformed response.")
        return str(parsed["response"]).strip()
