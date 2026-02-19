# 🛡️ IR Agent — Agentic SOC Incident Response Agent

A fully autonomous Incident Response (IR) agent for Agentic SOC architectures. Orchestrates the complete IR lifecycle — from detection through post-incident reporting — with pluggable integrations, predefined playbooks, and SLA-aware execution.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                      IR Agent Core                       │
│                                                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐             │
│  │ Playbook │  │ Incident │  │  Action  │             │
│  │  Engine  │  │ Manager  │  │  Engine  │             │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘             │
│       │              │              │                   │
│  ┌────┴──────────────┴──────────────┴─────┐            │
│  │          Integration Layer              │            │
│  ├─────┬──────┬──────┬─────────┬──────────┤            │
│  │ EDR │  FW  │ IAM  │Ticketing│ ThreatIn │            │
│  └─────┴──────┴──────┴─────────┴──────────┘            │
│                                                         │
│  ┌─────────────────────────────────────────┐            │
│  │        Agent Handoff Registry           │            │
│  │  (Detection · Triage · ThreatIntel)     │            │
│  └─────────────────────────────────────────┘            │
└─────────────────────────────────────────────────────────┘
```

## Capabilities (20)

| # | Capability | Method |
|---|-----------|--------|
| 1 | Automate containment actions | `automate_containment()` |
| 2 | Isolate compromised hosts | `isolate_compromised_hosts()` |
| 3 | Block malicious IPs | `block_malicious_ips()` |
| 4 | Disable user accounts | `disable_user_accounts()` |
| 5 | Trigger playbook execution | `trigger_playbook()` |
| 6 | Escalate critical incidents | `escalate_critical_incidents()` |
| 7 | Collect forensic artifacts | `collect_forensic_artifacts()` |
| 8 | Generate incident timelines | `generate_incident_timeline()` |
| 9 | Coordinate agent handoffs | `coordinate_handoff()` |
| 10 | Enrich alert context | `enrich_alert_context()` |
| 11 | Execute remediation steps | `execute_remediation()` |
| 12 | Restore affected systems | `restore_affected_systems()` |
| 13 | Document response actions | `get_action_audit_trail()` |
| 14 | Notify stakeholder teams | `notify_stakeholder_teams()` |
| 15 | Update ticket status | `update_ticket_status()` |
| 16 | Revoke compromised credentials | `revoke_compromised_credentials()` |
| 17 | Quarantine malicious files | `quarantine_malicious_files()` |
| 18 | Validate eradication completeness | `validate_eradication()` |
| 19 | Track SLA compliance | `track_sla_compliance()` |
| 20 | Produce post-incident reports | `produce_post_incident_report()` |

## Project Structure

```
ir_agent/
├── __init__.py          # Package exports
├── ir_agent.py          # Core IR Agent — all 20 capabilities
├── models.py            # Data models, enums, SLA policies
├── integrations.py      # Abstract interfaces + mock implementations
├── playbooks.py         # Playbook engine + 6 predefined playbooks
└── demo.py              # End-to-end demo (C2 + Phishing scenarios)
```

## Quick Start

```bash
# Clone and run the demo
cd ir_agent
python demo.py
```

No external dependencies required — runs on Python 3.10+ standard library.

## Usage

### Create and respond to an incident

```python
import asyncio
from ir_agent import IRAgent, IncidentSeverity

async def main():
    agent = IRAgent()

    # Create incident from alert
    incident = agent.create_incident(
        title="Cobalt Strike Beacon Detected",
        severity=IncidentSeverity.CRITICAL,
        attack_type="c2",
        description="C2 beacon detected on workstation",
        indicators=[
            {"type": "ip", "value": "185.220.100.241", "confidence": 0.95},
            {"type": "hash", "value": "a1b2c3d4...", "confidence": 0.97, "tags": ["/tmp/implant.exe"]},
        ],
        affected_assets=[
            {"hostname": "WS-FIN-042", "ip": "10.0.5.42", "type": "endpoint", "owner": "jsmith"},
        ],
    )

    # Run full automated response
    results = await agent.run_full_response(incident)

asyncio.run(main())
```

### Execute individual capabilities

```python
# Isolate hosts
await agent.isolate_compromised_hosts(incident, hostnames=["WS-FIN-042"])

# Block IPs
await agent.block_malicious_ips(incident, ips=["185.220.100.241"], duration_hours=72)

# Disable accounts
await agent.disable_user_accounts(incident, user_ids=["jsmith"])

# Collect forensics
await agent.collect_forensic_artifacts(incident, artifact_types=["memory_dump", "pcap"])

# Run specific playbook
from ir_agent import PlaybookType
await agent.trigger_playbook(incident, PlaybookType.RANSOMWARE)

# Generate timeline
timeline = await agent.generate_incident_timeline(incident)

# Check SLA
sla = await agent.track_sla_compliance(incident)

# Generate report
report = await agent.produce_post_incident_report(incident)
```

### Agent handoff (multi-agent SOC)

```python
# Register peer agents
agent.register_handoff_target("threat_intel_agent", threat_intel_handler)
agent.register_handoff_target("detection_agent", detection_handler)

# Hand off with context
await agent.coordinate_handoff(
    incident, "threat_intel_agent",
    context={"campaign_suspected": "APT29"}
)
```

## Playbooks

Six predefined response playbooks with step-by-step execution:

| Playbook | Trigger | Steps | Auto-Execute |
|----------|---------|-------|-------------|
| **Malware Response** | malware, trojan, virus, worm | 12 | ✅ |
| **Phishing Response** | phishing, spear_phishing, BEC | 10 | ✅ |
| **Ransomware Response** | ransomware, crypto_locker | 14 | ✅ |
| **Brute Force Response** | brute_force, credential_stuffing | 8 | ✅ |
| **Data Exfiltration** | data_exfil, data_theft | 8 | ❌ (approval) |
| **C2 Communication** | c2, beacon, backdoor | 10 | ✅ |

Playbooks are auto-selected based on attack type, or can be triggered manually.

## Integrations

All integrations are abstract interfaces — swap in your production tools:

| Interface | Purpose | Example Implementations |
|-----------|---------|----------------------|
| `EDRIntegration` | Endpoint isolation, forensics, quarantine | CrowdStrike, Defender, SentinelOne |
| `FirewallIntegration` | IP/domain/URL blocking | Palo Alto, Fortinet, Zscaler |
| `IAMIntegration` | Account disable, credential revoke, MFA | Azure AD, Okta, AWS IAM |
| `TicketingIntegration` | Ticket create/update/close | ServiceNow, Jira |
| `ThreatIntelIntegration` | IOC enrichment | MISP, VirusTotal, Recorded Future |
| `NotificationIntegration` | Alerts and escalations | Slack, Teams, PagerDuty |

### Implementing a real integration

```python
from ir_agent.integrations import EDRIntegration

class CrowdStrikeEDR(EDRIntegration):
    def __init__(self, client_id: str, client_secret: str):
        self.client = FalconAPI(client_id, client_secret)

    async def isolate_host(self, hostname: str, reason: str):
        aid = await self.client.get_aid(hostname)
        return await self.client.contain_host(aid)

    # ... implement remaining methods

# Inject into agent
agent = IRAgent(edr=CrowdStrikeEDR("id", "secret"))
```

## SLA Policies

Built-in SLA tracking per severity:

| Severity | Acknowledge | Contain | Eradicate | Resolve |
|----------|-------------|---------|-----------|---------|
| Critical | 5 min | 30 min | 2 hr | 4 hr |
| High | 15 min | 1 hr | 4 hr | 8 hr |
| Medium | 30 min | 2 hr | 8 hr | 24 hr |
| Low | 1 hr | 8 hr | 24 hr | 72 hr |

SLA breaches auto-escalate for critical incidents.

## Demo Output

```
INCIDENT RESPONSE SUMMARY
══════════════════════════
  Incident ID:      INC-E87E9E3E
  Severity:         CRITICAL
  Attack Type:      c2
  Affected Assets:  2
  IOCs Processed:   5
  Actions Taken:    20
  Playbook:         C2 Communication Response
  Steps Executed:   10
  SLA Compliant:    ✅ Yes
```

## License

MIT
