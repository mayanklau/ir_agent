"""
IR Agent - Integration Interfaces
Abstract interfaces for EDR, SIEM, Firewall, IAM, Ticketing, SOAR integrations.
Swap in real implementations (CrowdStrike, Sentinel, PAN, etc.)
"""

import asyncio
import logging
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional
from datetime import datetime

logger = logging.getLogger("ir_agent.integrations")


# ─────────────────────────────────────────────
# EDR Integration (CrowdStrike, Defender, S1)
# ─────────────────────────────────────────────

class EDRIntegration(ABC):
    """Endpoint Detection & Response integration."""

    @abstractmethod
    async def isolate_host(self, hostname: str, reason: str) -> Dict[str, Any]:
        """Network-isolate a compromised endpoint."""
        pass

    @abstractmethod
    async def unisolate_host(self, hostname: str) -> Dict[str, Any]:
        """Remove network isolation from an endpoint."""
        pass

    @abstractmethod
    async def collect_forensics(self, hostname: str, artifact_types: List[str]) -> Dict[str, Any]:
        """Collect forensic artifacts from endpoint (memory, disk, logs)."""
        pass

    @abstractmethod
    async def quarantine_file(self, hostname: str, file_path: str, file_hash: str) -> Dict[str, Any]:
        """Quarantine a malicious file on endpoint."""
        pass

    @abstractmethod
    async def kill_process(self, hostname: str, process_id: int) -> Dict[str, Any]:
        """Kill a malicious process on endpoint."""
        pass

    @abstractmethod
    async def get_endpoint_status(self, hostname: str) -> Dict[str, Any]:
        """Get current status and health of endpoint."""
        pass

    @abstractmethod
    async def run_scan(self, hostname: str, scan_type: str = "full") -> Dict[str, Any]:
        """Trigger malware scan on endpoint."""
        pass


class MockEDR(EDRIntegration):
    """Mock EDR for development/testing."""

    async def isolate_host(self, hostname: str, reason: str) -> Dict[str, Any]:
        logger.info(f"[EDR] Isolating host: {hostname} | Reason: {reason}")
        await asyncio.sleep(0.1)
        return {"status": "isolated", "hostname": hostname, "timestamp": datetime.utcnow().isoformat()}

    async def unisolate_host(self, hostname: str) -> Dict[str, Any]:
        logger.info(f"[EDR] Un-isolating host: {hostname}")
        return {"status": "active", "hostname": hostname}

    async def collect_forensics(self, hostname: str, artifact_types: List[str]) -> Dict[str, Any]:
        logger.info(f"[EDR] Collecting forensics from {hostname}: {artifact_types}")
        return {
            "hostname": hostname,
            "artifacts": [{"type": t, "status": "collected", "path": f"/forensics/{hostname}/{t}"} for t in artifact_types],
            "collection_id": f"FC-{hostname[:4]}-{datetime.utcnow().strftime('%H%M%S')}"
        }

    async def quarantine_file(self, hostname: str, file_path: str, file_hash: str) -> Dict[str, Any]:
        logger.info(f"[EDR] Quarantining file on {hostname}: {file_path}")
        return {"status": "quarantined", "hostname": hostname, "file": file_path, "hash": file_hash}

    async def kill_process(self, hostname: str, process_id: int) -> Dict[str, Any]:
        logger.info(f"[EDR] Killing process {process_id} on {hostname}")
        return {"status": "killed", "pid": process_id, "hostname": hostname}

    async def get_endpoint_status(self, hostname: str) -> Dict[str, Any]:
        return {"hostname": hostname, "status": "online", "agent_version": "7.12.0", "last_seen": datetime.utcnow().isoformat()}

    async def run_scan(self, hostname: str, scan_type: str = "full") -> Dict[str, Any]:
        logger.info(f"[EDR] Running {scan_type} scan on {hostname}")
        return {"hostname": hostname, "scan_type": scan_type, "status": "initiated", "scan_id": f"SC-{hostname[:4]}"}


# ─────────────────────────────────────────────
# Firewall Integration (Palo Alto, Fortinet)
# ─────────────────────────────────────────────

class FirewallIntegration(ABC):
    """Firewall / Network Security integration."""

    @abstractmethod
    async def block_ip(self, ip_address: str, direction: str = "both", duration_hours: int = 24) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def unblock_ip(self, ip_address: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def block_domain(self, domain: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def block_url(self, url: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def get_blocked_list(self) -> List[Dict[str, Any]]:
        pass


class MockFirewall(FirewallIntegration):
    """Mock Firewall for development/testing."""

    def __init__(self):
        self._blocked_ips = {}
        self._blocked_domains = {}

    async def block_ip(self, ip_address: str, direction: str = "both", duration_hours: int = 24) -> Dict[str, Any]:
        logger.info(f"[FW] Blocking IP: {ip_address} | Direction: {direction} | Duration: {duration_hours}h")
        self._blocked_ips[ip_address] = {"direction": direction, "duration": duration_hours, "blocked_at": datetime.utcnow().isoformat()}
        return {"status": "blocked", "ip": ip_address, "rule_id": f"FW-BLK-{len(self._blocked_ips)}"}

    async def unblock_ip(self, ip_address: str) -> Dict[str, Any]:
        self._blocked_ips.pop(ip_address, None)
        return {"status": "unblocked", "ip": ip_address}

    async def block_domain(self, domain: str) -> Dict[str, Any]:
        logger.info(f"[FW] Blocking domain: {domain}")
        self._blocked_domains[domain] = {"blocked_at": datetime.utcnow().isoformat()}
        return {"status": "blocked", "domain": domain}

    async def block_url(self, url: str) -> Dict[str, Any]:
        logger.info(f"[FW] Blocking URL: {url}")
        return {"status": "blocked", "url": url}

    async def get_blocked_list(self) -> List[Dict[str, Any]]:
        return [{"type": "ip", "value": k, **v} for k, v in self._blocked_ips.items()] + \
               [{"type": "domain", "value": k, **v} for k, v in self._blocked_domains.items()]


# ─────────────────────────────────────────────
# IAM Integration (Azure AD, Okta, AWS IAM)
# ─────────────────────────────────────────────

class IAMIntegration(ABC):
    """Identity & Access Management integration."""

    @abstractmethod
    async def disable_account(self, user_id: str, reason: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def enable_account(self, user_id: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def revoke_sessions(self, user_id: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def revoke_credentials(self, user_id: str, credential_type: str = "all") -> Dict[str, Any]:
        pass

    @abstractmethod
    async def force_password_reset(self, user_id: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def get_user_info(self, user_id: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def revoke_mfa(self, user_id: str) -> Dict[str, Any]:
        pass


class MockIAM(IAMIntegration):
    """Mock IAM for development/testing."""

    async def disable_account(self, user_id: str, reason: str) -> Dict[str, Any]:
        logger.info(f"[IAM] Disabling account: {user_id} | Reason: {reason}")
        return {"status": "disabled", "user_id": user_id, "reason": reason}

    async def enable_account(self, user_id: str) -> Dict[str, Any]:
        return {"status": "enabled", "user_id": user_id}

    async def revoke_sessions(self, user_id: str) -> Dict[str, Any]:
        logger.info(f"[IAM] Revoking all sessions for: {user_id}")
        return {"status": "sessions_revoked", "user_id": user_id, "sessions_terminated": 5}

    async def revoke_credentials(self, user_id: str, credential_type: str = "all") -> Dict[str, Any]:
        logger.info(f"[IAM] Revoking {credential_type} credentials for: {user_id}")
        return {"status": "credentials_revoked", "user_id": user_id, "type": credential_type}

    async def force_password_reset(self, user_id: str) -> Dict[str, Any]:
        logger.info(f"[IAM] Forcing password reset for: {user_id}")
        return {"status": "password_reset_forced", "user_id": user_id}

    async def get_user_info(self, user_id: str) -> Dict[str, Any]:
        return {"user_id": user_id, "email": f"{user_id}@corp.com", "department": "Engineering", "status": "active", "mfa_enabled": True}

    async def revoke_mfa(self, user_id: str) -> Dict[str, Any]:
        logger.info(f"[IAM] Revoking MFA for: {user_id}")
        return {"status": "mfa_revoked", "user_id": user_id}


# ─────────────────────────────────────────────
# Ticketing Integration (ServiceNow, Jira)
# ─────────────────────────────────────────────

class TicketingIntegration(ABC):
    """Ticketing / ITSM integration."""

    @abstractmethod
    async def create_ticket(self, title: str, description: str, severity: str, assignee: str = "") -> Dict[str, Any]:
        pass

    @abstractmethod
    async def update_ticket(self, ticket_id: str, status: str, comment: str = "") -> Dict[str, Any]:
        pass

    @abstractmethod
    async def close_ticket(self, ticket_id: str, resolution: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def get_ticket(self, ticket_id: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def add_comment(self, ticket_id: str, comment: str) -> Dict[str, Any]:
        pass


class MockTicketing(TicketingIntegration):
    """Mock Ticketing for development/testing."""

    def __init__(self):
        self._tickets = {}
        self._counter = 0

    async def create_ticket(self, title: str, description: str, severity: str, assignee: str = "") -> Dict[str, Any]:
        self._counter += 1
        ticket_id = f"TICK-{self._counter:04d}"
        self._tickets[ticket_id] = {
            "id": ticket_id, "title": title, "description": description,
            "severity": severity, "status": "open", "assignee": assignee,
            "created_at": datetime.utcnow().isoformat(), "comments": []
        }
        logger.info(f"[TICKET] Created: {ticket_id} - {title}")
        return self._tickets[ticket_id]

    async def update_ticket(self, ticket_id: str, status: str, comment: str = "") -> Dict[str, Any]:
        if ticket_id in self._tickets:
            self._tickets[ticket_id]["status"] = status
            if comment:
                self._tickets[ticket_id]["comments"].append({"text": comment, "time": datetime.utcnow().isoformat()})
            logger.info(f"[TICKET] Updated {ticket_id} -> {status}")
        return self._tickets.get(ticket_id, {"error": "not_found"})

    async def close_ticket(self, ticket_id: str, resolution: str) -> Dict[str, Any]:
        if ticket_id in self._tickets:
            self._tickets[ticket_id]["status"] = "closed"
            self._tickets[ticket_id]["resolution"] = resolution
        return self._tickets.get(ticket_id, {"error": "not_found"})

    async def get_ticket(self, ticket_id: str) -> Dict[str, Any]:
        return self._tickets.get(ticket_id, {"error": "not_found"})

    async def add_comment(self, ticket_id: str, comment: str) -> Dict[str, Any]:
        if ticket_id in self._tickets:
            self._tickets[ticket_id]["comments"].append({"text": comment, "time": datetime.utcnow().isoformat()})
        return {"status": "comment_added", "ticket_id": ticket_id}


# ─────────────────────────────────────────────
# Threat Intelligence Integration
# ─────────────────────────────────────────────

class ThreatIntelIntegration(ABC):
    """Threat Intelligence Platform integration."""

    @abstractmethod
    async def enrich_ip(self, ip_address: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def enrich_domain(self, domain: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def enrich_hash(self, file_hash: str) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def get_threat_context(self, indicator: str) -> Dict[str, Any]:
        pass


class MockThreatIntel(ThreatIntelIntegration):
    """Mock Threat Intel for development/testing."""

    async def enrich_ip(self, ip_address: str) -> Dict[str, Any]:
        logger.info(f"[TI] Enriching IP: {ip_address}")
        return {
            "ip": ip_address, "reputation": "malicious", "confidence": 0.92,
            "threat_types": ["c2", "botnet"], "country": "RU",
            "asn": "AS12345", "first_seen": "2024-01-15", "last_seen": "2025-02-01",
            "related_campaigns": ["APT29-Cozy", "DarkHalo"],
            "tags": ["apt", "state-sponsored"]
        }

    async def enrich_domain(self, domain: str) -> Dict[str, Any]:
        return {
            "domain": domain, "reputation": "suspicious", "confidence": 0.78,
            "category": "phishing", "registrar": "namecheap",
            "created_date": "2025-01-28", "dns_records": ["A: 185.220.100.1"]
        }

    async def enrich_hash(self, file_hash: str) -> Dict[str, Any]:
        return {
            "hash": file_hash, "verdict": "malicious", "confidence": 0.95,
            "malware_family": "Cobalt Strike", "file_type": "PE32",
            "av_detections": 48, "sandbox_behavior": ["process_injection", "registry_persistence"]
        }

    async def get_threat_context(self, indicator: str) -> Dict[str, Any]:
        return {
            "indicator": indicator,
            "related_indicators": [f"related_{i}" for i in range(3)],
            "campaigns": ["APT29"],
            "ttps": ["T1059.001", "T1055.003", "T1071.001"]
        }


# ─────────────────────────────────────────────
# Notification Integration (Slack, Teams, Email)
# ─────────────────────────────────────────────

class NotificationIntegration(ABC):
    """Notification / Communication integration."""

    @abstractmethod
    async def send_alert(self, channel: str, message: str, severity: str, metadata: Dict[str, Any] = None) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def send_escalation(self, recipient: str, incident_summary: Dict[str, Any]) -> Dict[str, Any]:
        pass

    @abstractmethod
    async def send_report(self, recipients: List[str], report: Dict[str, Any]) -> Dict[str, Any]:
        pass


class MockNotification(NotificationIntegration):
    """Mock Notification for development/testing."""

    def __init__(self):
        self.sent_messages = []

    async def send_alert(self, channel: str, message: str, severity: str, metadata: Dict[str, Any] = None) -> Dict[str, Any]:
        msg = {"channel": channel, "message": message, "severity": severity, "metadata": metadata, "sent_at": datetime.utcnow().isoformat()}
        self.sent_messages.append(msg)
        logger.info(f"[NOTIFY] Alert -> {channel}: {message[:80]}...")
        return {"status": "sent", "channel": channel}

    async def send_escalation(self, recipient: str, incident_summary: Dict[str, Any]) -> Dict[str, Any]:
        logger.info(f"[NOTIFY] Escalation -> {recipient}")
        return {"status": "escalated", "recipient": recipient}

    async def send_report(self, recipients: List[str], report: Dict[str, Any]) -> Dict[str, Any]:
        logger.info(f"[NOTIFY] Report -> {recipients}")
        return {"status": "sent", "recipients": recipients}
