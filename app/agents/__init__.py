"""Independent Phase 4 defensive cybersecurity AI agent implementations."""

from app.agents.base import AgentDraftOutput, BaseSecurityAgent
from app.agents.incident_response_agent import IncidentResponseAgent
from app.agents.investigation_agent import InvestigationAgent
from app.agents.llm_client import OllamaClient, OllamaHealthStatus
from app.agents.log_analysis_agent import LogAnalysisAgent
from app.agents.network_monitoring_agent import NetworkMonitoringAgent
from app.agents.schemas import (
    AgentFinding,
    AgentInput,
    AgentMetadata,
    AgentResult,
    EvidenceItem,
)
from app.agents.threat_detection_agent import ThreatDetectionAgent
from app.agents.threat_intel_agent import (
    LocalJsonThreatIntelAdapter,
    OptionalHttpThreatIntelAdapter,
    ThreatIntelAdapter,
    ThreatIntelligenceAgent,
)

__all__ = [
    "AgentDraftOutput",
    "AgentFinding",
    "AgentInput",
    "AgentMetadata",
    "AgentResult",
    "BaseSecurityAgent",
    "EvidenceItem",
    "IncidentResponseAgent",
    "InvestigationAgent",
    "LocalJsonThreatIntelAdapter",
    "LogAnalysisAgent",
    "NetworkMonitoringAgent",
    "OllamaClient",
    "OllamaHealthStatus",
    "OptionalHttpThreatIntelAdapter",
    "ThreatDetectionAgent",
    "ThreatIntelAdapter",
    "ThreatIntelligenceAgent",
]
