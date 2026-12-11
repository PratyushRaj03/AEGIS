"""Core infrastructure utilities for the AEGIS desktop application."""

from app.core.exceptions import (
    AegisError,
    ConfigurationError,
    DatabaseError,
    DatasetError,
    InitializationError,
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
    "DatasetError",
    "InitializationError",
    "ServiceError",
    "TelemetryError",
    "WorkerCancelledError",
    "resolve_project_root",
]
