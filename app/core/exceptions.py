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


class TelemetryError(AegisError):
    """Raised when PCAP validation, ingestion, or flow extraction fails."""


class DatasetError(AegisError):
    """Raised when dataset import, inspection, or normalization fails."""


class WorkerCancelledError(AegisError):
    """Raised internally when a background worker job is cancelled by the user."""


class MLError(AegisError):
    """Raised when ML preprocessing, training, evaluation, or inference fails."""


class ModelCompatibilityError(MLError):
    """Raised when a saved model artifact fails checksum or schema compatibility checks."""


class DataLeakageError(MLError):
    """Raised when forbidden target/identifier columns or split leakage are detected."""


class AgentError(AegisError):
    """Base exception for individual defensive AI agent failures."""


class AgentExecutionError(AgentError):
    """Raised when an individual agent encounters an unrecoverable execution error."""


class LLMUnavailableError(AgentError):
    """Raised when a configured local LLM backend (e.g., Ollama) is unreachable."""


class OrchestrationError(AegisError):
    """Base exception for LangGraph multi-agent orchestration failures."""


class InvestigationTimeoutError(OrchestrationError):
    """Raised when a coordinated investigation exceeds its time budget."""


class InvestigationLoopError(OrchestrationError):
    """Raised when orchestration approaches or hits a routing-loop/step safeguard."""


class IncidentError(AegisError):
    """Raised when incident lifecycle validation or evidence association fails."""


class ReportGenerationError(AegisError):
    """Raised when report assembly or PDF/JSON export fails validation or rendering."""
