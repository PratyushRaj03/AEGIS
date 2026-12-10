"""Core infrastructure utilities for the AEGIS desktop application."""

from app.core.exceptions import (
    AegisError,
    ConfigurationError,
    DatabaseError,
    InitializationError,
    ServiceError,
)
from app.core.paths import AppPaths, resolve_project_root

__all__ = [
    "AegisError",
    "AppPaths",
    "ConfigurationError",
    "DatabaseError",
    "InitializationError",
    "ServiceError",
    "resolve_project_root",
]
