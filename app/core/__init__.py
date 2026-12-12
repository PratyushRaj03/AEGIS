"""Core infrastructure utilities for the AEGIS desktop application."""

from app.core.exceptions import (
    AegisError,
    ConfigurationError,
    DatabaseError,
    DataLeakageError,
    DatasetError,
    InitializationError,
    MLError,
    ModelCompatibilityError,
    ServiceError,
    TelemetryError,
    WorkerCancelledError,
)
from app.core.paths import AppPaths, resolve_project_root

__all__ = [
    "AegisError",
    "AppPaths",
    "ConfigurationError",
    "DatabaseError",
    "DataLeakageError",
    "DatasetError",
    "InitializationError",
    "MLError",
    "ModelCompatibilityError",
    "ServiceError",
    "TelemetryError",
    "WorkerCancelledError",
    "resolve_project_root",
]
