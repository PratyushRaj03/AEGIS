"""Structured Pydantic configuration management for AEGIS."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.exceptions import ConfigurationError

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]
EnvironmentName = Literal["development", "staging", "production", "test"]


class AppSettings(BaseSettings):
    """Validated runtime settings loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="AEGIS", min_length=1, max_length=64)
    app_subtitle: str = Field(
        default="Autonomous Cyber Threat Investigation System",
        min_length=1,
        max_length=128,
    )
    app_version: str = Field(default="0.9.0", min_length=1, max_length=32)
    phase_label: str = Field(
        default="Phase 9 — Advanced Intelligence & Correlation", min_length=1, max_length=64
    )
    environment: EnvironmentName = "development"
    debug: bool = False
    log_level: LogLevel = "INFO"

    workspace_name: str = Field(default="Local SOC Workstation", min_length=1, max_length=64)
    operator_name: str = Field(default="Local Analyst", min_length=1, max_length=64)

    database_path: str = Field(default="data/aegis.db", min_length=1)
    log_file_name: str = Field(default="aegis.log", min_length=1)
    log_max_bytes: int = Field(default=5 * 1024 * 1024, ge=65_536, le=50 * 1024 * 1024)
    log_backup_count: int = Field(default=5, ge=1, le=20)

    window_width: int = Field(default=1360, ge=1024, le=3840)
    window_height: int = Field(default=840, ge=680, le=2160)
    min_window_width: int = Field(default=1080, ge=900, le=1920)
    min_window_height: int = Field(default=680, ge=600, le=1200)
    reduced_motion: bool = False

    llm_enabled: bool = False
    ollama_base_url: str = Field(default="http://127.0.0.1:11434")
    ollama_model: str = Field(default="llama3.2", min_length=1, max_length=64)
    ollama_timeout_sec: int = Field(default=15, ge=2, le=120)
    threat_intel_external_enabled: bool = False
    threat_intel_external_url: str = Field(default="")
    max_investigation_steps: int = Field(default=12, ge=3, le=25)
    investigation_timeout_sec: int = Field(default=60, ge=5, le=600)
    ai_service_url: str = Field(default="http://127.0.0.1:8765")

    @field_validator("log_level", mode="before")
    @classmethod
    def normalize_log_level(cls, value: str) -> str:
        """Normalize log level input to uppercase."""
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("environment", mode="before")
    @classmethod
    def normalize_environment(cls, value: str) -> str:
        """Normalize environment name to lowercase."""
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("ollama_base_url", "ai_service_url")
    @classmethod
    def validate_local_endpoint_url(cls, value: str) -> str:
        """Validate local HTTP(S) service URLs without embedded credentials."""
        from app.core.security import validate_http_url

        return validate_http_url(value, allow_private_hosts=True, purpose="local service URL")

    @field_validator("threat_intel_external_url")
    @classmethod
    def validate_external_ti_url(cls, value: str) -> str:
        """Validate optional external TI URL when non-empty against SSRF & userinfo."""
        cleaned = str(value or "").strip()
        if not cleaned:
            return ""
        from app.core.security import validate_http_url

        return validate_http_url(
            cleaned, allow_private_hosts=False, purpose="threat_intel_external_url"
        )

    def safe_summary(self) -> dict[str, str | int | bool]:
        """Return a redacted configuration summary safe for logs and UI display."""
        return {
            "app_name": self.app_name,
            "app_version": self.app_version,
            "phase_label": self.phase_label,
            "environment": self.environment,
            "debug": self.debug,
            "log_level": self.log_level,
            "workspace_name": self.workspace_name,
            "database_path": self.database_path,
            "llm_enabled": self.llm_enabled,
            "ollama_model": self.ollama_model,
            "threat_intel_external_enabled": self.threat_intel_external_enabled,
        }


def load_settings(env_file: Path | str | None = None) -> AppSettings:
    """Load and validate application settings, wrapping failures in ConfigurationError."""
    from app.core.paths import is_frozen_bundle, resolve_user_data_root

    try:
        if env_file is not None:
            return AppSettings(_env_file=env_file)
        if is_frozen_bundle():
            user_env = resolve_user_data_root() / "config" / ".env"
            return AppSettings(_env_file=user_env)
        return AppSettings()
    except ValidationError as exc:
        raise ConfigurationError(f"Invalid AEGIS configuration: {exc}") from exc
