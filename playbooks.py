"""
IR Agent - Playbook Engine
Predefined response playbooks for common attack scenarios.
Each playbook is a sequence of steps the IR agent executes.
"""

from typing import Dict, List, Any, Callable
from dataclasses import dataclass, field
from enum import Enum
from models import PlaybookType, IncidentSeverity


@dataclass
class PlaybookStep:
    """Single step in a response playbook."""
    step_number: int
    name: str
    description: str
    action: str  # maps to IR agent method
    parameters: Dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = False
    timeout_seconds: int = 300
    on_failure: str = "continue"  # continue, abort, escalate
    condition: str = ""  # optional conditional expression


@dataclass
class Playbook:
    """Complete response playbook."""
    playbook_type: PlaybookType
    name: str
    description: str
    severity_threshold: IncidentSeverity
    steps: List[PlaybookStep] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    estimated_duration_minutes: int = 30
    auto_execute: bool = False


# ─────────────────────────────────────────────
# Playbook Definitions
# ─────────────────────────────────────────────

PLAYBOOKS: Dict[PlaybookType, Playbook] = {

    PlaybookType.MALWARE: Playbook(
        playbook_type=PlaybookType.MALWARE,
        name="Malware Incident Response",
        description="Standard response for malware detection on endpoints",
        severity_threshold=IncidentSeverity.HIGH,
        estimated_duration_minutes=45,
        auto_execute=True,
        tags=["malware", "endpoint", "containment"],
        steps=[
            PlaybookStep(1, "Enrich Alert", "Enrich IOCs from detection alert", "enrich_alert_context"),
            PlaybookStep(2, "Isolate Host", "Network-isolate the infected endpoint", "isolate_compromised_hosts",
                         parameters={"reason": "malware_detected"}, timeout_seconds=60),
            PlaybookStep(3, "Quarantine Malware", "Quarantine the detected malicious file", "quarantine_malicious_files"),
            PlaybookStep(4, "Kill Process", "Terminate malicious processes", "kill_malicious_process"),
            PlaybookStep(5, "Collect Forensics", "Gather memory dump and logs", "collect_forensic_artifacts",
                         parameters={"artifact_types": ["memory_dump", "log_bundle", "registry"]}),
            PlaybookStep(6, "Block C2", "Block command & control IPs/domains", "block_malicious_ips",
                         parameters={"direction": "both"}),
            PlaybookStep(7, "Check Lateral Movement", "Scan for spread to other hosts", "check_lateral_movement"),
            PlaybookStep(8, "Revoke Credentials", "Reset credentials of affected user", "revoke_compromised_credentials",
                         parameters={"credential_type": "all"}),
            PlaybookStep(9, "Validate Eradication", "Verify malware fully removed", "validate_eradication"),
            PlaybookStep(10, "Restore System", "Restore endpoint to clean state", "restore_affected_systems",
                          requires_approval=True),
            PlaybookStep(11, "Update Ticket", "Document actions in ticket", "update_ticket_status",
                          parameters={"status": "remediated"}),
            PlaybookStep(12, "Generate Report", "Create post-incident report", "produce_post_incident_report"),
        ]
    ),

    PlaybookType.PHISHING: Playbook(
        playbook_type=PlaybookType.PHISHING,
        name="Phishing Incident Response",
        description="Response for reported or detected phishing attempts",
        severity_threshold=IncidentSeverity.MEDIUM,
        estimated_duration_minutes=30,
        auto_execute=True,
        tags=["phishing", "email", "credential_theft"],
        steps=[
            PlaybookStep(1, "Enrich Indicators", "Analyze phishing email IOCs", "enrich_alert_context"),
            PlaybookStep(2, "Block Sender", "Block phishing sender domain/IP", "block_malicious_ips"),
            PlaybookStep(3, "Block Phishing URL", "Add malicious URL to blocklist", "block_malicious_url"),
            PlaybookStep(4, "Identify Victims", "Find all users who received/clicked", "identify_affected_users"),
            PlaybookStep(5, "Disable Compromised Accounts", "Disable accounts that entered credentials", "disable_user_accounts",
                         parameters={"reason": "phishing_credential_compromise"}),
            PlaybookStep(6, "Revoke Sessions", "Kill active sessions for compromised users", "revoke_compromised_credentials",
                         parameters={"credential_type": "sessions"}),
            PlaybookStep(7, "Force Password Reset", "Require password change", "force_password_reset"),
            PlaybookStep(8, "Collect Evidence", "Preserve email headers and attachments", "collect_forensic_artifacts",
                         parameters={"artifact_types": ["email_headers", "attachments", "log_bundle"]}),
            PlaybookStep(9, "Notify Users", "Alert affected users about phishing", "notify_stakeholder_teams",
                         parameters={"teams": ["affected_users", "security_awareness"]}),
            PlaybookStep(10, "Generate Report", "Document incident findings", "produce_post_incident_report"),
        ]
    ),

    PlaybookType.RANSOMWARE: Playbook(
        playbook_type=PlaybookType.RANSOMWARE,
        name="Ransomware Incident Response",
        description="Critical response for ransomware detection - IMMEDIATE CONTAINMENT",
        severity_threshold=IncidentSeverity.CRITICAL,
        estimated_duration_minutes=120,
        auto_execute=True,
        tags=["ransomware", "critical", "encryption", "containment"],
        steps=[
            PlaybookStep(1, "EMERGENCY Isolate", "Immediately isolate all affected hosts", "isolate_compromised_hosts",
                         parameters={"reason": "ransomware_emergency", "priority": "critical"}, timeout_seconds=30),
            PlaybookStep(2, "Escalate Immediately", "Escalate to CISO and IR Lead", "escalate_critical_incidents",
                         parameters={"escalation_level": "executive"}),
            PlaybookStep(3, "Block Lateral", "Block SMB/RDP across network segments", "block_lateral_protocols"),
            PlaybookStep(4, "Disable Accounts", "Disable all potentially compromised accounts", "disable_user_accounts",
                         parameters={"reason": "ransomware_containment", "scope": "affected_ou"}),
            PlaybookStep(5, "Preserve Evidence", "Collect forensics before remediation", "collect_forensic_artifacts",
                         parameters={"artifact_types": ["memory_dump", "disk_image", "log_bundle", "registry", "pcap"]}),
            PlaybookStep(6, "Identify Variant", "Determine ransomware family and variant", "enrich_alert_context"),
            PlaybookStep(7, "Map Blast Radius", "Identify all encrypted/affected systems", "map_blast_radius"),
            PlaybookStep(8, "Block C2 Infrastructure", "Block all known C2 channels", "block_malicious_ips"),
            PlaybookStep(9, "Revoke All Credentials", "Organization-wide credential reset for affected scope", "revoke_compromised_credentials",
                         parameters={"credential_type": "all", "scope": "affected_scope"}, requires_approval=True),
            PlaybookStep(10, "Validate Eradication", "Ensure ransomware fully removed", "validate_eradication"),
            PlaybookStep(11, "Restore from Backup", "Begin system restoration from clean backups", "restore_affected_systems",
                          requires_approval=True),
            PlaybookStep(12, "Verify Restoration", "Validate restored systems are clean", "verify_restoration"),
            PlaybookStep(13, "Notify Stakeholders", "Notify legal, executive, and affected parties", "notify_stakeholder_teams",
                          parameters={"teams": ["executive", "legal", "communications", "affected_business_units"]}),
            PlaybookStep(14, "Generate Report", "Comprehensive post-incident report", "produce_post_incident_report"),
        ]
    ),

    PlaybookType.BRUTE_FORCE: Playbook(
        playbook_type=PlaybookType.BRUTE_FORCE,
        name="Brute Force Attack Response",
        description="Response for detected brute force or credential stuffing attacks",
        severity_threshold=IncidentSeverity.MEDIUM,
        estimated_duration_minutes=20,
        auto_execute=True,
        tags=["brute_force", "credential_stuffing", "authentication"],
        steps=[
            PlaybookStep(1, "Block Source IPs", "Block attacking IP addresses", "block_malicious_ips",
                         parameters={"duration_hours": 72}),
            PlaybookStep(2, "Enrich Attackers", "Gather intel on attacking IPs", "enrich_alert_context"),
            PlaybookStep(3, "Check Compromised", "Identify any successfully compromised accounts", "identify_compromised_accounts"),
            PlaybookStep(4, "Disable Compromised", "Disable any breached accounts", "disable_user_accounts",
                         parameters={"reason": "brute_force_compromise"}),
            PlaybookStep(5, "Force MFA Re-enrollment", "Reset MFA for compromised accounts", "revoke_compromised_credentials",
                         parameters={"credential_type": "mfa"}),
            PlaybookStep(6, "Notify Users", "Alert compromised users", "notify_stakeholder_teams",
                         parameters={"teams": ["affected_users"]}),
            PlaybookStep(7, "Update Ticket", "Document findings", "update_ticket_status"),
            PlaybookStep(8, "Generate Report", "Incident summary report", "produce_post_incident_report"),
        ]
    ),

    PlaybookType.DATA_EXFIL: Playbook(
        playbook_type=PlaybookType.DATA_EXFIL,
        name="Data Exfiltration Response",
        description="Response for detected or suspected data exfiltration",
        severity_threshold=IncidentSeverity.CRITICAL,
        estimated_duration_minutes=90,
        auto_execute=False,
        tags=["data_exfiltration", "dlp", "insider_threat"],
        steps=[
            PlaybookStep(1, "Isolate Source", "Isolate the exfiltrating endpoint", "isolate_compromised_hosts",
                         parameters={"reason": "data_exfiltration"}),
            PlaybookStep(2, "Block Destination", "Block exfiltration destination IPs/domains", "block_malicious_ips"),
            PlaybookStep(3, "Disable Account", "Disable the user account involved", "disable_user_accounts",
                         parameters={"reason": "data_exfiltration"}, requires_approval=True),
            PlaybookStep(4, "Collect Forensics", "Full forensic collection", "collect_forensic_artifacts",
                         parameters={"artifact_types": ["memory_dump", "disk_image", "log_bundle", "pcap", "browser_history"]}),
            PlaybookStep(5, "Assess Data Loss", "Determine what data was exfiltrated", "assess_data_exposure"),
            PlaybookStep(6, "Escalate", "Notify legal and compliance", "escalate_critical_incidents",
                         parameters={"escalation_level": "legal"}),
            PlaybookStep(7, "Notify Stakeholders", "Alert data owners and legal", "notify_stakeholder_teams",
                         parameters={"teams": ["legal", "compliance", "data_owners"]}),
            PlaybookStep(8, "Generate Report", "Detailed exfiltration report", "produce_post_incident_report"),
        ]
    ),

    PlaybookType.C2_COMMUNICATION: Playbook(
        playbook_type=PlaybookType.C2_COMMUNICATION,
        name="C2 Communication Response",
        description="Response for detected command & control communication",
        severity_threshold=IncidentSeverity.HIGH,
        auto_execute=True,
        tags=["c2", "beaconing", "backdoor"],
        steps=[
            PlaybookStep(1, "Enrich C2 IOCs", "Analyze C2 infrastructure indicators", "enrich_alert_context"),
            PlaybookStep(2, "Block C2 IPs/Domains", "Block all C2 communication channels", "block_malicious_ips"),
            PlaybookStep(3, "Isolate Beaconing Host", "Isolate the compromised endpoint", "isolate_compromised_hosts",
                         parameters={"reason": "c2_beaconing"}),
            PlaybookStep(4, "Kill C2 Process", "Terminate the beaconing process", "kill_malicious_process"),
            PlaybookStep(5, "Quarantine Implant", "Quarantine the C2 implant/backdoor", "quarantine_malicious_files"),
            PlaybookStep(6, "Collect Forensics", "Memory dump and PCAP for C2 analysis", "collect_forensic_artifacts",
                         parameters={"artifact_types": ["memory_dump", "pcap", "log_bundle"]}),
            PlaybookStep(7, "Hunt for Peers", "Search for other beaconing hosts", "hunt_related_activity"),
            PlaybookStep(8, "Revoke Credentials", "Reset compromised host credentials", "revoke_compromised_credentials"),
            PlaybookStep(9, "Validate Clean", "Verify C2 fully eradicated", "validate_eradication"),
            PlaybookStep(10, "Generate Report", "C2 incident report", "produce_post_incident_report"),
        ]
    ),
}


class PlaybookEngine:
    """
    Executes playbooks step-by-step, tracking progress and handling failures.
    """

    def __init__(self):
        self.playbooks = PLAYBOOKS
        self.execution_log: List[Dict[str, Any]] = []

    def get_playbook(self, playbook_type: PlaybookType) -> Playbook:
        """Retrieve a playbook by type."""
        if playbook_type not in self.playbooks:
            raise ValueError(f"No playbook found for type: {playbook_type}")
        return self.playbooks[playbook_type]

    def select_playbook(self, attack_type: str, severity: IncidentSeverity) -> PlaybookType:
        """Auto-select appropriate playbook based on attack type and severity."""
        attack_mapping = {
            "malware": PlaybookType.MALWARE,
            "trojan": PlaybookType.MALWARE,
            "virus": PlaybookType.MALWARE,
            "worm": PlaybookType.MALWARE,
            "phishing": PlaybookType.PHISHING,
            "spear_phishing": PlaybookType.PHISHING,
            "bec": PlaybookType.PHISHING,
            "ransomware": PlaybookType.RANSOMWARE,
            "crypto_locker": PlaybookType.RANSOMWARE,
            "brute_force": PlaybookType.BRUTE_FORCE,
            "credential_stuffing": PlaybookType.BRUTE_FORCE,
            "password_spray": PlaybookType.BRUTE_FORCE,
            "data_exfiltration": PlaybookType.DATA_EXFIL,
            "data_theft": PlaybookType.DATA_EXFIL,
            "c2": PlaybookType.C2_COMMUNICATION,
            "beacon": PlaybookType.C2_COMMUNICATION,
            "backdoor": PlaybookType.C2_COMMUNICATION,
            "command_and_control": PlaybookType.C2_COMMUNICATION,
        }

        attack_lower = attack_type.lower().replace(" ", "_")
        return attack_mapping.get(attack_lower, PlaybookType.MALWARE)

    def get_next_step(self, playbook_type: PlaybookType, current_step: int) -> PlaybookStep | None:
        """Get the next step in a playbook."""
        pb = self.get_playbook(playbook_type)
        for step in pb.steps:
            if step.step_number == current_step + 1:
                return step
        return None

    def get_step(self, playbook_type: PlaybookType, step_number: int) -> PlaybookStep | None:
        """Get a specific step."""
        pb = self.get_playbook(playbook_type)
        for step in pb.steps:
            if step.step_number == step_number:
                return step
        return None

    def total_steps(self, playbook_type: PlaybookType) -> int:
        """Total number of steps in a playbook."""
        return len(self.get_playbook(playbook_type).steps)

    def log_step_execution(self, playbook_type: PlaybookType, step: PlaybookStep, result: Dict[str, Any], success: bool):
        """Log the result of a step execution."""
        self.execution_log.append({
            "playbook": playbook_type.value,
            "step_number": step.step_number,
            "step_name": step.name,
            "success": success,
            "result": result,
        })
