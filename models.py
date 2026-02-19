"""
IR Agent - Data Models & Enumerations
Agentic SOC - Incident Response Agent
"""

from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, Dict, List, Any
from datetime import datetime
import uuid


# ─────────────────────────────────────────────
# Enumerations
# ─────────────────────────────────────────────

class IncidentSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class IncidentStatus(Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINING = "containing"
    ERADICATING = "eradicating"
    RECOVERING = "recovering"
    CLOSED = "closed"
    ESCALATED = "escalated"


class ActionType(Enum):
    CONTAIN = "contain"
    ISOLATE = "isolate"
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"
    QUARANTINE_FILE = "quarantine_file"
    REVOKE_CREDENTIALS = "revoke_credentials"
    EXECUTE_PLAYBOOK = "execute_playbook"
    COLLECT_FORENSICS = "collect_forensics"
    REMEDIATE = "remediate"
    RESTORE = "restore"
    ESCALATE = "escalate"
    NOTIFY = "notify"
    ENRICH = "enrich"
    UPDATE_TICKET = "update_ticket"
    GENERATE_REPORT = "generate_report"


class ActionStatus(Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


class PlaybookType(Enum):
    MALWARE = "malware_response"
    PHISHING = "phishing_response"
    RANSOMWARE = "ransomware_response"
    DATA_EXFIL = "data_exfiltration_response"
    BRUTE_FORCE = "brute_force_response"
    INSIDER_THREAT = "insider_threat_response"
    LATERAL_MOVEMENT = "lateral_movement_response"
    C2_COMMUNICATION = "c2_communication_response"
    PRIVILEGE_ESCALATION = "privilege_escalation_response"
    SUPPLY_CHAIN = "supply_chain_response"


# ─────────────────────────────────────────────
# Data Classes
# ─────────────────────────────────────────────

@dataclass
class ThreatIndicator:
    """Represents an IOC or threat indicator."""
    indicator_type: str  # ip, domain, hash, url, email
    value: str
    confidence: float = 0.0
    source: str = ""
    tags: List[str] = field(default_factory=list)
    first_seen: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)


@dataclass
class AffectedAsset:
    """Represents a compromised or affected asset."""
    asset_id: str
    hostname: str
    ip_address: str
    asset_type: str  # endpoint, server, network_device, cloud_resource
    os: str = ""
    owner: str = ""
    business_unit: str = ""
    criticality: str = "medium"
    is_isolated: bool = False
    is_restored: bool = False


@dataclass
class ForensicArtifact:
    """Collected forensic evidence."""
    artifact_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    artifact_type: str = ""  # memory_dump, disk_image, log_bundle, pcap, registry
    source_host: str = ""
    collection_time: datetime = field(default_factory=datetime.utcnow)
    hash_sha256: str = ""
    size_bytes: int = 0
    storage_path: str = ""
    chain_of_custody: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class ResponseAction:
    """An individual response action taken by the IR agent."""
    action_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    action_type: ActionType = ActionType.CONTAIN
    target: str = ""
    description: str = ""
    status: ActionStatus = ActionStatus.PENDING
    initiated_at: datetime = field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    initiated_by: str = "ir_agent"
    result: Dict[str, Any] = field(default_factory=dict)
    rollback_available: bool = False
    error: Optional[str] = None


@dataclass
class TimelineEvent:
    """A single event in the incident timeline."""
    timestamp: datetime
    event_type: str
    description: str
    source: str = ""
    severity: str = "info"
    raw_data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Incident:
    """Master incident object tracking the full IR lifecycle."""
    incident_id: str = field(default_factory=lambda: f"INC-{uuid.uuid4().hex[:8].upper()}")
    title: str = ""
    description: str = ""
    severity: IncidentSeverity = IncidentSeverity.MEDIUM
    status: IncidentStatus = IncidentStatus.NEW
    attack_type: str = ""
    kill_chain_phase: str = ""
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

    # Stakeholders
    assigned_to: str = "ir_agent"
    escalated_to: Optional[str] = None
    notified_teams: List[str] = field(default_factory=list)

    # Collections
    indicators: List[ThreatIndicator] = field(default_factory=list)
    affected_assets: List[AffectedAsset] = field(default_factory=list)
    forensic_artifacts: List[ForensicArtifact] = field(default_factory=list)
    response_actions: List[ResponseAction] = field(default_factory=list)
    timeline: List[TimelineEvent] = field(default_factory=list)

    # Timestamps & SLA
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    sla_deadline: Optional[datetime] = None
    resolved_at: Optional[datetime] = None

    # Playbook
    playbook: Optional[PlaybookType] = None
    playbook_step: int = 0

    # Enrichment
    enrichment_data: Dict[str, Any] = field(default_factory=dict)

    # Eradication verification
    eradication_verified: bool = False

    def add_timeline_event(self, event_type: str, description: str, source: str = "ir_agent", severity: str = "info"):
        self.timeline.append(TimelineEvent(
            timestamp=datetime.utcnow(),
            event_type=event_type,
            description=description,
            source=source,
            severity=severity
        ))
        self.updated_at = datetime.utcnow()


@dataclass
class SLAPolicy:
    """SLA policies per severity level."""
    severity: IncidentSeverity
    acknowledgement_minutes: int
    containment_minutes: int
    eradication_minutes: int
    resolution_minutes: int


# Default SLA policies
DEFAULT_SLA_POLICIES = {
    IncidentSeverity.CRITICAL: SLAPolicy(IncidentSeverity.CRITICAL, 5, 30, 120, 240),
    IncidentSeverity.HIGH: SLAPolicy(IncidentSeverity.HIGH, 15, 60, 240, 480),
    IncidentSeverity.MEDIUM: SLAPolicy(IncidentSeverity.MEDIUM, 30, 120, 480, 1440),
    IncidentSeverity.LOW: SLAPolicy(IncidentSeverity.LOW, 60, 480, 1440, 4320),
}
