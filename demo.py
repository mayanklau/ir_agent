"""
IR Agent - Demo Runner
Simulates a complete incident response lifecycle.
"""

import asyncio
import json
import sys
import os

# Add parent dir to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ir_agent import IRAgent
from models import IncidentSeverity, PlaybookType


async def demo_malware_incident():
    """Simulate a malware incident response from detection to closure."""

    print("\n" + "█" * 60)
    print("  AGENTIC SOC - IR AGENT DEMO")
    print("  Scenario: Cobalt Strike beacon detected on workstation")
    print("█" * 60 + "\n")

    # Initialize IR Agent with mock integrations
    agent = IRAgent()

    # Register a mock Threat Intel agent for handoff demo
    async def threat_intel_handler(payload):
        return {"status": "received", "analysis": "APT29 campaign match - high confidence"}

    agent.register_handoff_target("threat_intel_agent", threat_intel_handler)

    # ─── Create Incident ───────────────────────
    incident = agent.create_incident(
        title="Cobalt Strike Beacon Detected - Workstation WS-FINANCE-042",
        severity=IncidentSeverity.CRITICAL,
        attack_type="c2",
        description=(
            "EDR alert: Cobalt Strike beacon detected on WS-FINANCE-042. "
            "Process svchost.exe spawned abnormal child process with known C2 "
            "beaconing pattern to 185.220.100.241:443 every 60s. "
            "User jsmith (Finance Dept) was logged in at time of detection."
        ),
        indicators=[
            {"type": "ip", "value": "185.220.100.241", "confidence": 0.95, "source": "edr_detection", "tags": ["c2", "cobalt_strike"]},
            {"type": "ip", "value": "91.219.236.12", "confidence": 0.88, "source": "network_monitor", "tags": ["c2", "backup_channel"]},
            {"type": "domain", "value": "update-service-cdn.com", "confidence": 0.92, "source": "dns_logs", "tags": ["c2", "dga"]},
            {"type": "hash", "value": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2", "confidence": 0.97, "source": "edr_detection", "tags": ["/tmp/svc_update.exe"]},
            {"type": "hash", "value": "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678", "confidence": 0.85, "source": "sandbox", "tags": ["/tmp/payload.dll"]},
        ],
        affected_assets=[
            {"hostname": "WS-FINANCE-042", "ip": "10.0.5.42", "type": "endpoint", "os": "Windows 11", "owner": "jsmith", "business_unit": "Finance", "criticality": "high"},
            {"hostname": "FS-FINANCE-01", "ip": "10.0.5.10", "type": "server", "os": "Windows Server 2022", "owner": "svc_finance", "business_unit": "Finance", "criticality": "critical"},
        ],
    )

    print(f"✅ Incident Created: {incident.incident_id}")
    print(f"   Severity: {incident.severity.value.upper()}")
    print(f"   Assets: {len(incident.affected_assets)} | IOCs: {len(incident.indicators)}")
    print()

    # ─── Run Full Automated Response ───────────
    results = await agent.run_full_response(incident)

    # ─── Demo Agent Handoff ────────────────────
    print("\n[DEMO] Testing agent handoff to Threat Intel Agent...")
    handoff_result = await agent.coordinate_handoff(
        incident, "threat_intel_agent",
        context={"priority": "immediate", "campaign_suspected": "APT29"}
    )
    print(f"   Handoff result: {handoff_result['status']}")

    # ─── Print Summary ─────────────────────────
    print("\n" + "═" * 60)
    print("  INCIDENT RESPONSE SUMMARY")
    print("═" * 60)

    report = results.get("report", {})
    summary = report.get("executive_summary", {})

    print(f"\n  Incident ID:      {summary.get('incident_id', 'N/A')}")
    print(f"  Title:            {summary.get('title', 'N/A')}")
    print(f"  Severity:         {summary.get('severity', 'N/A').upper()}")
    print(f"  Attack Type:      {summary.get('attack_type', 'N/A')}")
    print(f"  Duration:         {summary.get('duration_minutes', 0):.1f} minutes")
    print(f"  Affected Assets:  {summary.get('total_affected_assets', 0)}")
    print(f"  IOCs Processed:   {summary.get('total_indicators', 0)}")
    print(f"  Actions Taken:    {summary.get('total_actions_taken', 0)}")
    print(f"  Eradicated:       {'✅ Yes' if summary.get('eradication_verified') else '⚠️  Pending'}")
    print(f"  SLA Compliant:    {'✅ Yes' if summary.get('sla_compliant') else '⚠️  Breach'}")

    # Playbook execution summary
    playbook_results = results.get("playbook", {})
    print(f"\n  Playbook:         {playbook_results.get('playbook', 'N/A')}")
    print(f"  Steps Executed:   {len(playbook_results.get('steps_executed', []))}")
    print(f"  Playbook Status:  {playbook_results.get('status', 'N/A')}")

    # Response actions breakdown
    resp = report.get("response_summary", {})
    print(f"\n  Actions Summary:")
    print(f"    Total:          {resp.get('total_actions', 0)}")
    print(f"    Successful:     {resp.get('successful', 0)}")
    print(f"    Failed:         {resp.get('failed', 0)}")

    # Timeline stats
    timeline = results.get("timeline", {})
    print(f"\n  Timeline Events:  {timeline.get('total_events', 0)}")
    phase_summary = timeline.get("phase_summary", {})
    for phase, count in phase_summary.items():
        print(f"    {phase:20s} {count} events")

    # Recommendations
    recs = report.get("lessons_learned", {}).get("recommendations", [])
    if recs:
        print(f"\n  Recommendations:")
        for i, rec in enumerate(recs, 1):
            print(f"    {i}. {rec}")

    # Notifications
    notified = report.get("notifications_sent", [])
    if notified:
        print(f"\n  Teams Notified:   {', '.join(notified)}")

    print("\n" + "═" * 60)
    print("  IR AGENT DEMO COMPLETE")
    print("═" * 60 + "\n")

    return incident, results


async def demo_phishing_incident():
    """Simulate a phishing incident response."""

    print("\n" + "█" * 60)
    print("  SCENARIO 2: Phishing Campaign Detected")
    print("█" * 60 + "\n")

    agent = IRAgent()

    incident = agent.create_incident(
        title="Targeted Phishing Campaign - Credential Harvesting",
        severity=IncidentSeverity.HIGH,
        attack_type="phishing",
        description=(
            "Multiple employees reported suspicious email claiming to be from IT department. "
            "Email contains link to fake SSO login page. 3 users confirmed clicking the link."
        ),
        indicators=[
            {"type": "domain", "value": "corp-sso-login.evil.com", "confidence": 0.98, "source": "email_gateway"},
            {"type": "ip", "value": "203.0.113.50", "confidence": 0.90, "source": "email_headers"},
            {"type": "url", "value": "https://corp-sso-login.evil.com/auth/login", "confidence": 0.99, "source": "user_report"},
        ],
        affected_assets=[
            {"hostname": "WS-HR-015", "ip": "10.0.3.15", "type": "endpoint", "owner": "agarcia", "business_unit": "HR", "criticality": "medium"},
            {"hostname": "WS-SALES-089", "ip": "10.0.4.89", "type": "endpoint", "owner": "bwilson", "business_unit": "Sales", "criticality": "medium"},
            {"hostname": "WS-ENG-112", "ip": "10.0.6.112", "type": "endpoint", "owner": "clee", "business_unit": "Engineering", "criticality": "high"},
        ],
    )

    results = await agent.run_full_response(incident)

    print(f"\n✅ Phishing Incident {incident.incident_id} - Response Complete")
    print(f"   Actions Taken: {len(incident.response_actions)}")
    print(f"   Users Affected: {len(incident.affected_assets)}")
    print()

    return incident, results


async def main():
    """Run all demo scenarios."""
    print("\n" + "▓" * 60)
    print("  AGENTIC SOC - INCIDENT RESPONSE AGENT")
    print("  Full Capability Demonstration")
    print("▓" * 60)

    # Scenario 1: C2/Malware (Critical)
    inc1, res1 = await demo_malware_incident()

    # Scenario 2: Phishing (High)
    inc2, res2 = await demo_phishing_incident()

    # Final stats
    print("\n" + "▓" * 60)
    print("  ALL SCENARIOS COMPLETE")
    print(f"  Incidents Processed: 2")
    print(f"  Total Actions:       {len(inc1.response_actions) + len(inc2.response_actions)}")
    print("▓" * 60 + "\n")


if __name__ == "__main__":
    asyncio.run(main())
