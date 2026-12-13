"""Core infrastructure utilities for the AEGIS desktop application."""

from app.core.exceptions import (
    AegisError,
    AgentError,
    AgentExecutionError,
    ConfigurationError,
    DatabaseError,
    DataLeakageError,
    DatasetError,
    InitializationError,
    InvestigationLoopError,
    InvestigationTimeoutError,
    LLMUnavailableError,
    MLError,
    ModelCompatibilityError,
    OrchestrationError,
    ServiceError,
    TelemetryError,
    WorkerCancelledError,
)
from app.core.paths import AppPaths, resolve_project_root

__all__ = [
    "AegisError",
    "AgentError",
    "AgentExecutionError",
    "AppPaths",
    "ConfigurationError",
    "DatabaseError",
    "DataLeakageError",
    "DatasetError",
    "InitializationError",
    "InvestigationLoopError",
    "InvestigationTimeoutError",
    "LLMUnavailableError",
    "MLError",
    "ModelCompatibilityError",
    "OrchestrationError",
    "ServiceError",
    "TelemetryError",
    "WorkerCancelledError",
    "resolve_project_root",
]
