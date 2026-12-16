"""Structured rotating application logging with sensitive-data redaction."""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from app.config.settings import AppSettings

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_SENSITIVE_KEY_WORDS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "auth_token",
    "client_secret",
    "private_key",
    "authorization",
    "token",
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)^(.*?(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|"
    r"auth[_-]?token|client[_-]?secret|private[_-]?key|authorization|bearer[_-]?token|"
    r"session[_-]?token|refresh[_-]?token)|token)$"
)

_SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|"
        r"auth[_-]?token|client[_-]?secret|private[_-]?key|x-api-key|token)\b"
        r"(\s*[:=]\s*)([^\s,;\"'&]+)"
    ),
    re.compile(
        r"(?i)([\"'](?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|"
        r"auth[_-]?token|client[_-]?secret|private[_-]?key|authorization|token)[\"']\s*[:=]\s*)"
        r"([\"'])([^\"'\r\n]+)\2"
    ),
    re.compile(r"(?i)\b((?:Bearer|Basic)\s+)([A-Za-z0-9._\-+/=]+)"),
    re.compile(r"(?i)(https?://)([^/@\s]+:[^/@\s]+)@"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{10,})\b"),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{10,})\b"),
)


def redact_sensitive_text(text: str) -> str:
    """Mask potential credentials, tokens, URL userinfo, and API keys before storage/logs."""
    masked = text
    masked = _SENSITIVE_PATTERNS[3].sub(r"\1[REDACTED]@", masked)
    masked = _SENSITIVE_PATTERNS[1].sub(r"\1\2[REDACTED]\2", masked)
    masked = _SENSITIVE_PATTERNS[0].sub(r"\1\2[REDACTED]", masked)
    masked = _SENSITIVE_PATTERNS[2].sub(r"\1[REDACTED]", masked)
    masked = _SENSITIVE_PATTERNS[4].sub("[REDACTED_GITHUB_TOKEN]", masked)
    masked = _SENSITIVE_PATTERNS[5].sub("[REDACTED_API_KEY]", masked)
    return masked


def is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key name represents credentials, tokens, or secrets."""
    normalized = str(key).strip().lower()
    if not normalized:
        return False
    return bool(_SENSITIVE_KEY_RE.match(normalized)) or any(
        normalized == kw or normalized.endswith(f"_{kw}") or normalized.endswith(f"-{kw}")
        for kw in _SENSITIVE_KEY_WORDS
    )


def redact_nested_value(value: Any) -> Any:
    """Recursively redact sensitive keys, tokens, URL credentials, and passwords."""
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, list):
        return [redact_nested_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_nested_value(item) for item in value]
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            is_secret_scalar = (isinstance(v, str) and bool(v.strip())) or (
                isinstance(v, (int, float)) and not isinstance(v, bool)
            )
            if is_sensitive_key(key_str) and is_secret_scalar:
                redacted[key_str] = "[REDACTED]"
            else:
                redacted[key_str] = redact_nested_value(v)
        return redacted
    return value


class SensitiveDataFilter(logging.Filter):
    """Logging filter that sanitizes log messages to prevent secret leakage."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize formatted message text and reset args so formatting stays safe."""
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_sensitive_text(rendered)
        record.args = ()
        return True


def configure_logging(
    settings: AppSettings,
    logs_dir: Path,
    *,
    enable_console: bool = True,
) -> Path:
    """Configure root rotating file and console handlers for AEGIS."""
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = logs_dir / settings.log_file_name

    effective_level = logging.DEBUG if settings.debug else getattr(logging, settings.log_level)

    root_logger = logging.getLogger("aegis")
    root_logger.setLevel(effective_level)
    root_logger.propagate = False

    # Clear existing handlers cleanly so reconfiguration (e.g. in tests) does not duplicate lines.
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(fmt=LOG_FORMAT, datefmt=LOG_DATE_FORMAT)
    redaction_filter = SensitiveDataFilter()

    file_handler = RotatingFileHandler(
        filename=log_file,
        maxBytes=settings.log_max_bytes,
        backupCount=settings.log_backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(effective_level)
    file_handler.setFormatter(formatter)
    file_handler.addFilter(redaction_filter)
    root_logger.addHandler(file_handler)

    if enable_console:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(effective_level)
        console_handler.setFormatter(formatter)
        console_handler.addFilter(redaction_filter)
        root_logger.addHandler(console_handler)

    return log_file


def get_logger(module_name: str) -> logging.Logger:
    """Return a namespaced logger under the aegis hierarchy."""
    if module_name.startswith("aegis"):
        return logging.getLogger(module_name)
    return logging.getLogger(f"aegis.{module_name}")
