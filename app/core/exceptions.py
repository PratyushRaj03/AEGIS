"""Structured domain exceptions for the AEGIS desktop application."""


class AegisError(Exception):
    """Base exception for all AEGIS application errors."""


class ConfigurationError(AegisError):
    """Raised when configuration loading or validation fails."""


class DatabaseError(AegisError):
    """Raised when local database initialization or persistence fails."""


class InitializationError(AegisError):
    """Raised when core application startup fails."""


class ServiceError(AegisError):
    """Raised when an internal application service encounters an error."""
