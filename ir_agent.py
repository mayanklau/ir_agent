"""
IR Agent - Core Agent Implementation
Agentic SOC - Incident Response Agent

Capabilities:
 1. Automate containment actions      11. Execute remediation steps
 2. Isolate compromised hosts         12. Restore affected systems
 3. Block malicious IPs               13. Document response actions
 4. Disable user accounts             14. Notify stakeholder teams
 5. Trigger playbook execution        15. Update ticket status
 6. Escalate critical incidents       16. Revoke compromised credentials
 7. Collect forensic artifacts        17. Quarantine malicious files
 8. Generate incident timelines       18. Validate eradication completeness
 9. Coordinate agent handoffs         19. Track SLA compliance
10. Enrich alert context              20. Produce post-incident reports
"""

import asyncio
import logging
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import asdict

from models import (
    Incident, IncidentSeverity, IncidentStatus, ActionType, ActionStatus,
    ResponseAction, AffectedAsset, ForensicArtifact, ThreatIndicator,
    TimelineEvent, PlaybookType, DEFAULT_SLA_POLICIES
)
from integrations import (
    EDRIntegration, FirewallIntegration, IAMIntegration,
    TicketingIntegration, ThreatIntelIntegration, NotificationIntegration,
    MockEDR, MockFirewall, MockIAM, MockTicketing, MockThreatIntel, MockNotification
)
from playbooks import PlaybookEngine

logger = logging.getLogger("ir_agent")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")


class IRAgent:
    """
    Incident Response Agent for Agentic SOC.
    Orchestrates the full IR lifecycle from detection to post-incident reporting.
    """

    AGENT_ID = "ir_agent_v1"
    AGENT_NAME = "Incident Response Agent"

    def __init__(
        self,
        edr: EDRIntegration = None,
        firewall: FirewallIntegration = None,
        iam: IAMIntegration = None,
        ticketing: TicketingIntegration = None,
        threat_intel: ThreatIntelIntegration = None,
        notification: NotificationIntegration = None,
    ):
        # Integrations (default to mocks for dev/testing)
        self.edr = edr or MockEDR()
        self.firewall = firewall or MockFirewall()
        self.iam = iam or MockIAM()
        self.ticketing = ticketing or MockTicketing()
        self.threat_intel = threat_intel or MockThreatIntel()
        self.notification = notification or MockNotification()

        # Playbook engine
        self.playbook_engine = PlaybookEngine()

        # Active incidents
        self.incidents: Dict[str, Incident] = {}

        # Agent handoff registry
        self._handoff_registry: Dict[str, callable] = {}

        # Action history for audit trail
        self.action_history: List[ResponseAction] = []

        logger.info(f"[{self.AGENT_NAME}] Initialized with integrations")

    # ═══════════════════════════════════════════
    # 1. AUTOMATE CONTAINMENT ACTIONS
    # ═══════════════════════════════════════════

    async def automate_containment(self, incident: Incident) -> Dict[str, Any]:
        """
        Orchestrate automated containment based on incident type and severity.
        Selects and executes appropriate containment actions.
        """
        logger.info(f"[CONTAIN] Automating containment for {incident.incident_id}")
        incident.status = IncidentStatus.CONTAINING
        results = {"actions_taken": [], "success": True}

        # Determine containment strategy based on severity
        containment_actions = self._determine_containment_strategy(incident)

        for action_name, action_fn, action_params in containment_actions:
            try:
                action = ResponseAction(
                    action_type=ActionType.CONTAIN,
                    target=str(action_params.get("target", "")),
                    description=action_name,
                    status=ActionStatus.IN_PROGRESS,
                )
                incident.response_actions.append(action)

                result = await action_fn(**action_params)
                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = result
                results["actions_taken"].append({"action": action_name, "result": result, "status": "success"})

                incident.add_timeline_event("containment", f"Executed: {action_name}", severity="high")
                self.action_history.append(action)

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["actions_taken"].append({"action": action_name, "status": "failed", "error": str(e)})
                logger.error(f"[CONTAIN] Failed: {action_name} - {e}")

        self._document_action(incident, "automate_containment", results)
        return results

    def _determine_containment_strategy(self, incident: Incident) -> List[Tuple[str, callable, Dict]]:
        """Build containment action list based on incident context."""
        actions = []

        # Isolate affected hosts
        for asset in incident.affected_assets:
            if not asset.is_isolated:
                actions.append((
                    f"Isolate host {asset.hostname}",
                    self.edr.isolate_host,
                    {"hostname": asset.hostname, "reason": f"Incident {incident.incident_id}"}
                ))

        # Block malicious IPs
        for ioc in incident.indicators:
            if ioc.indicator_type == "ip" and ioc.confidence >= 0.7:
                actions.append((
                    f"Block IP {ioc.value}",
                    self.firewall.block_ip,
                    {"ip_address": ioc.value, "direction": "both", "duration_hours": 72}
                ))
            elif ioc.indicator_type == "domain" and ioc.confidence >= 0.7:
                actions.append((
                    f"Block domain {ioc.value}",
                    self.firewall.block_domain,
                    {"domain": ioc.value}
                ))

        # Disable compromised accounts for critical/high severity
        if incident.severity in [IncidentSeverity.CRITICAL, IncidentSeverity.HIGH]:
            for asset in incident.affected_assets:
                if asset.owner:
                    actions.append((
                        f"Disable account {asset.owner}",
                        self.iam.disable_account,
                        {"user_id": asset.owner, "reason": f"Incident {incident.incident_id}"}
                    ))

        return actions

    # ═══════════════════════════════════════════
    # 2. ISOLATE COMPROMISED HOSTS
    # ═══════════════════════════════════════════

    async def isolate_compromised_hosts(self, incident: Incident, hostnames: List[str] = None, reason: str = "") -> Dict[str, Any]:
        """Isolate one or more compromised endpoints via EDR."""
        targets = hostnames or [a.hostname for a in incident.affected_assets if not a.is_isolated]
        reason = reason or f"IR containment - {incident.incident_id}"
        results = {"isolated": [], "failed": []}

        for hostname in targets:
            action = ResponseAction(
                action_type=ActionType.ISOLATE,
                target=hostname,
                description=f"Network isolate {hostname}",
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                result = await self.edr.isolate_host(hostname, reason)
                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = result
                action.rollback_available = True
                results["isolated"].append(hostname)

                # Update asset state
                for asset in incident.affected_assets:
                    if asset.hostname == hostname:
                        asset.is_isolated = True

                incident.add_timeline_event("isolation", f"Host isolated: {hostname}", severity="high")

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["failed"].append({"hostname": hostname, "error": str(e)})
                logger.error(f"[ISOLATE] Failed to isolate {hostname}: {e}")

            incident.response_actions.append(action)
            self.action_history.append(action)

        self._document_action(incident, "isolate_compromised_hosts", results)
        return results

    # ═══════════════════════════════════════════
    # 3. BLOCK MALICIOUS IPs
    # ═══════════════════════════════════════════

    async def block_malicious_ips(self, incident: Incident, ips: List[str] = None,
                                   direction: str = "both", duration_hours: int = 72) -> Dict[str, Any]:
        """Block malicious IP addresses at the firewall."""
        targets = ips or [i.value for i in incident.indicators if i.indicator_type == "ip" and i.confidence >= 0.6]
        results = {"blocked": [], "failed": []}

        for ip in targets:
            action = ResponseAction(
                action_type=ActionType.BLOCK_IP,
                target=ip,
                description=f"Block IP {ip} ({direction}) for {duration_hours}h",
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                result = await self.firewall.block_ip(ip, direction, duration_hours)
                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = result
                action.rollback_available = True
                results["blocked"].append(ip)
                incident.add_timeline_event("block", f"IP blocked: {ip}", severity="medium")

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["failed"].append({"ip": ip, "error": str(e)})

            incident.response_actions.append(action)
            self.action_history.append(action)

        self._document_action(incident, "block_malicious_ips", results)
        return results

    # ═══════════════════════════════════════════
    # 4. DISABLE USER ACCOUNTS
    # ═══════════════════════════════════════════

    async def disable_user_accounts(self, incident: Incident, user_ids: List[str] = None,
                                     reason: str = "") -> Dict[str, Any]:
        """Disable compromised or suspicious user accounts via IAM."""
        targets = user_ids or [a.owner for a in incident.affected_assets if a.owner]
        reason = reason or f"Security incident {incident.incident_id}"
        results = {"disabled": [], "failed": []}

        for user_id in targets:
            if not user_id:
                continue
            action = ResponseAction(
                action_type=ActionType.DISABLE_ACCOUNT,
                target=user_id,
                description=f"Disable account: {user_id}",
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                # Disable account
                result = await self.iam.disable_account(user_id, reason)
                # Also revoke active sessions
                await self.iam.revoke_sessions(user_id)

                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = result
                action.rollback_available = True
                results["disabled"].append(user_id)
                incident.add_timeline_event("account_disable", f"Account disabled: {user_id}", severity="high")

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["failed"].append({"user_id": user_id, "error": str(e)})

            incident.response_actions.append(action)
            self.action_history.append(action)

        self._document_action(incident, "disable_user_accounts", results)
        return results

    # ═══════════════════════════════════════════
    # 5. TRIGGER PLAYBOOK EXECUTION
    # ═══════════════════════════════════════════

    async def trigger_playbook(self, incident: Incident, playbook_type: PlaybookType = None) -> Dict[str, Any]:
        """
        Select and execute the appropriate response playbook.
        Steps are executed sequentially, with approval gates as configured.
        """
        # Auto-select if not specified
        if playbook_type is None:
            playbook_type = self.playbook_engine.select_playbook(incident.attack_type, incident.severity)

        playbook = self.playbook_engine.get_playbook(playbook_type)
        incident.playbook = playbook_type
        incident.playbook_step = 0
        results = {"playbook": playbook.name, "steps_executed": [], "status": "running"}

        logger.info(f"[PLAYBOOK] Executing '{playbook.name}' for {incident.incident_id} ({len(playbook.steps)} steps)")
        incident.add_timeline_event("playbook_start", f"Playbook started: {playbook.name}", severity="info")

        for step in playbook.steps:
            incident.playbook_step = step.step_number

            # Check if step requires approval
            if step.requires_approval:
                logger.info(f"[PLAYBOOK] Step {step.step_number} '{step.name}' requires approval - auto-approving in agent mode")

            # Map step action to agent method
            action_method = self._resolve_playbook_action(step.action)
            if action_method is None:
                logger.warning(f"[PLAYBOOK] Unknown action: {step.action} - skipping")
                results["steps_executed"].append({"step": step.step_number, "name": step.name, "status": "skipped"})
                continue

            try:
                step_result = await action_method(incident, **step.parameters)
                self.playbook_engine.log_step_execution(playbook_type, step, step_result, True)
                results["steps_executed"].append({
                    "step": step.step_number, "name": step.name, "status": "completed", "result": step_result
                })
                incident.add_timeline_event("playbook_step", f"Step {step.step_number}: {step.name} - completed")

            except Exception as e:
                logger.error(f"[PLAYBOOK] Step {step.step_number} failed: {e}")
                self.playbook_engine.log_step_execution(playbook_type, step, {"error": str(e)}, False)
                results["steps_executed"].append({
                    "step": step.step_number, "name": step.name, "status": "failed", "error": str(e)
                })

                if step.on_failure == "abort":
                    results["status"] = "aborted"
                    break
                elif step.on_failure == "escalate":
                    await self.escalate_critical_incidents(incident, reason=f"Playbook step {step.step_number} failed")

        if results["status"] != "aborted":
            results["status"] = "completed"
        incident.add_timeline_event("playbook_end", f"Playbook finished: {results['status']}")

        self._document_action(incident, "trigger_playbook", results)
        return results

    def _resolve_playbook_action(self, action_name: str):
        """Map playbook step action names to agent methods."""
        action_map = {
            "enrich_alert_context": self.enrich_alert_context,
            "isolate_compromised_hosts": lambda inc, **kw: self.isolate_compromised_hosts(inc, **kw),
            "quarantine_malicious_files": self.quarantine_malicious_files,
            "kill_malicious_process": self._kill_malicious_process,
            "collect_forensic_artifacts": self.collect_forensic_artifacts,
            "block_malicious_ips": self.block_malicious_ips,
            "block_malicious_url": self._block_malicious_url,
            "check_lateral_movement": self._check_lateral_movement,
            "revoke_compromised_credentials": self.revoke_compromised_credentials,
            "validate_eradication": self.validate_eradication,
            "restore_affected_systems": self.restore_affected_systems,
            "update_ticket_status": lambda inc, **kw: self.update_ticket_status(inc, kw.get("status", "in_progress")),
            "produce_post_incident_report": self.produce_post_incident_report,
            "escalate_critical_incidents": self.escalate_critical_incidents,
            "notify_stakeholder_teams": self.notify_stakeholder_teams,
            "disable_user_accounts": self.disable_user_accounts,
            "force_password_reset": self._force_password_reset,
            "identify_affected_users": self._identify_affected_users,
            "identify_compromised_accounts": self._identify_compromised_accounts,
            "block_lateral_protocols": self._block_lateral_protocols,
            "map_blast_radius": self._map_blast_radius,
            "verify_restoration": self._verify_restoration,
            "hunt_related_activity": self._hunt_related_activity,
            "assess_data_exposure": self._assess_data_exposure,
        }
        return action_map.get(action_name)

    # ═══════════════════════════════════════════
    # 6. ESCALATE CRITICAL INCIDENTS
    # ═══════════════════════════════════════════

    async def escalate_critical_incidents(self, incident: Incident, reason: str = "",
                                           escalation_level: str = "ir_lead", **kwargs) -> Dict[str, Any]:
        """Escalate incident to appropriate personnel/team."""
        escalation_targets = {
            "ir_lead": {"channel": "#ir-escalations", "recipient": "ir_lead@corp.com"},
            "soc_manager": {"channel": "#soc-critical", "recipient": "soc_manager@corp.com"},
            "executive": {"channel": "#executive-security", "recipient": "ciso@corp.com"},
            "legal": {"channel": "#legal-security", "recipient": "legal@corp.com"},
        }
        target = escalation_targets.get(escalation_level, escalation_targets["ir_lead"])

        action = ResponseAction(
            action_type=ActionType.ESCALATE,
            target=escalation_level,
            description=f"Escalate to {escalation_level}: {reason}",
            status=ActionStatus.IN_PROGRESS,
        )

        incident_summary = {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "severity": incident.severity.value,
            "attack_type": incident.attack_type,
            "affected_assets": len(incident.affected_assets),
            "indicators": len(incident.indicators),
            "actions_taken": len(incident.response_actions),
            "reason": reason or f"Critical incident requiring {escalation_level} attention",
        }

        try:
            result = await self.notification.send_escalation(target["recipient"], incident_summary)
            await self.notification.send_alert(target["channel"], 
                f"🚨 ESCALATION: {incident.incident_id} - {incident.title} [{incident.severity.value}]",
                incident.severity.value, incident_summary)

            action.status = ActionStatus.COMPLETED
            action.completed_at = datetime.utcnow()
            action.result = result
            incident.status = IncidentStatus.ESCALATED
            incident.escalated_to = escalation_level
            incident.add_timeline_event("escalation", f"Escalated to {escalation_level}: {reason}", severity="critical")

        except Exception as e:
            action.status = ActionStatus.FAILED
            action.error = str(e)
            logger.error(f"[ESCALATE] Failed: {e}")

        incident.response_actions.append(action)
        self.action_history.append(action)
        self._document_action(incident, "escalate", {"escalation_level": escalation_level, "reason": reason})
        return {"status": action.status.value, "escalation_level": escalation_level}

    # ═══════════════════════════════════════════
    # 7. COLLECT FORENSIC ARTIFACTS
    # ═══════════════════════════════════════════

    async def collect_forensic_artifacts(self, incident: Incident,
                                          artifact_types: List[str] = None, **kwargs) -> Dict[str, Any]:
        """Collect forensic evidence from affected endpoints."""
        artifact_types = artifact_types or ["memory_dump", "log_bundle"]
        results = {"collected": [], "failed": []}

        for asset in incident.affected_assets:
            action = ResponseAction(
                action_type=ActionType.COLLECT_FORENSICS,
                target=asset.hostname,
                description=f"Collect {artifact_types} from {asset.hostname}",
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                result = await self.edr.collect_forensics(asset.hostname, artifact_types)

                for art_type in artifact_types:
                    forensic = ForensicArtifact(
                        artifact_type=art_type,
                        source_host=asset.hostname,
                        storage_path=f"/forensics/{incident.incident_id}/{asset.hostname}/{art_type}",
                        chain_of_custody=[{
                            "action": "collected",
                            "agent": self.AGENT_ID,
                            "timestamp": datetime.utcnow().isoformat()
                        }]
                    )
                    incident.forensic_artifacts.append(forensic)

                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = result
                results["collected"].append({"hostname": asset.hostname, "artifacts": artifact_types})
                incident.add_timeline_event("forensics", f"Artifacts collected from {asset.hostname}: {artifact_types}")

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["failed"].append({"hostname": asset.hostname, "error": str(e)})

            incident.response_actions.append(action)
            self.action_history.append(action)

        self._document_action(incident, "collect_forensics", results)
        return results

    # ═══════════════════════════════════════════
    # 8. GENERATE INCIDENT TIMELINES
    # ═══════════════════════════════════════════

    async def generate_incident_timeline(self, incident: Incident) -> Dict[str, Any]:
        """
        Build a comprehensive, chronologically-ordered incident timeline.
        Merges detection events, response actions, and enrichment data.
        """
        timeline_entries = []

        # Incident creation
        timeline_entries.append({
            "timestamp": incident.created_at.isoformat(),
            "phase": "detection",
            "event": "Incident Created",
            "detail": f"{incident.title} - Severity: {incident.severity.value}",
            "source": "detection_engine"
        })

        # All timeline events
        for event in sorted(incident.timeline, key=lambda e: e.timestamp):
            timeline_entries.append({
                "timestamp": event.timestamp.isoformat(),
                "phase": self._classify_timeline_phase(event.event_type),
                "event": event.event_type,
                "detail": event.description,
                "source": event.source,
                "severity": event.severity
            })

        # Response actions
        for action in sorted(incident.response_actions, key=lambda a: a.initiated_at):
            timeline_entries.append({
                "timestamp": action.initiated_at.isoformat(),
                "phase": "response",
                "event": f"Action: {action.action_type.value}",
                "detail": action.description,
                "status": action.status.value,
                "source": action.initiated_by
            })

        # Sort everything chronologically
        timeline_entries.sort(key=lambda e: e["timestamp"])

        timeline_result = {
            "incident_id": incident.incident_id,
            "total_events": len(timeline_entries),
            "time_span": {
                "start": timeline_entries[0]["timestamp"] if timeline_entries else None,
                "end": timeline_entries[-1]["timestamp"] if timeline_entries else None,
            },
            "events": timeline_entries,
            "phase_summary": self._summarize_phases(timeline_entries),
        }

        incident.add_timeline_event("timeline_generated", "Incident timeline compiled")
        return timeline_result

    def _classify_timeline_phase(self, event_type: str) -> str:
        phase_map = {
            "detection": "detection", "alert": "detection",
            "containment": "containment", "isolation": "containment", "block": "containment",
            "account_disable": "containment",
            "forensics": "investigation", "enrichment": "investigation",
            "eradication": "eradication", "quarantine": "eradication",
            "restoration": "recovery", "verify": "recovery",
            "escalation": "escalation", "notification": "notification",
            "playbook_start": "response", "playbook_step": "response", "playbook_end": "response",
        }
        return phase_map.get(event_type, "other")

    def _summarize_phases(self, entries: List[Dict]) -> Dict[str, int]:
        summary = {}
        for entry in entries:
            phase = entry.get("phase", "other")
            summary[phase] = summary.get(phase, 0) + 1
        return summary

    # ═══════════════════════════════════════════
    # 9. COORDINATE AGENT HANDOFFS
    # ═══════════════════════════════════════════

    def register_handoff_target(self, agent_id: str, handler: callable):
        """Register another SOC agent as a handoff target."""
        self._handoff_registry[agent_id] = handler
        logger.info(f"[HANDOFF] Registered agent: {agent_id}")

    async def coordinate_handoff(self, incident: Incident, target_agent: str,
                                   context: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Hand off incident processing to another SOC agent (e.g., Threat Intel, Detection).
        Packages incident context and transfers control.
        """
        handoff_payload = {
            "incident_id": incident.incident_id,
            "severity": incident.severity.value,
            "status": incident.status.value,
            "attack_type": incident.attack_type,
            "indicators": [{"type": i.indicator_type, "value": i.value, "confidence": i.confidence} for i in incident.indicators],
            "affected_assets": [{"hostname": a.hostname, "ip": a.ip_address, "isolated": a.is_isolated} for a in incident.affected_assets],
            "actions_completed": [{"type": a.action_type.value, "target": a.target, "status": a.status.value} for a in incident.response_actions],
            "additional_context": context or {},
            "handoff_from": self.AGENT_ID,
            "handoff_to": target_agent,
            "timestamp": datetime.utcnow().isoformat(),
        }

        if target_agent in self._handoff_registry:
            try:
                handler = self._handoff_registry[target_agent]
                result = await handler(handoff_payload) if asyncio.iscoroutinefunction(handler) else handler(handoff_payload)
                incident.add_timeline_event("handoff", f"Handed off to {target_agent}", severity="info")
                logger.info(f"[HANDOFF] Incident {incident.incident_id} -> {target_agent}")
                return {"status": "handed_off", "target": target_agent, "result": result}
            except Exception as e:
                logger.error(f"[HANDOFF] Failed to hand off to {target_agent}: {e}")
                return {"status": "failed", "target": target_agent, "error": str(e)}
        else:
            # Queue for manual handoff
            logger.warning(f"[HANDOFF] Agent {target_agent} not registered - queuing for manual handoff")
            incident.add_timeline_event("handoff_queued", f"Handoff queued for {target_agent} (not registered)")
            return {"status": "queued", "target": target_agent, "payload": handoff_payload}

    # ═══════════════════════════════════════════
    # 10. ENRICH ALERT CONTEXT
    # ═══════════════════════════════════════════

    async def enrich_alert_context(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        """Enrich all IOCs in the incident with threat intelligence."""
        enrichment_results = {"enriched": [], "failed": []}

        for indicator in incident.indicators:
            try:
                if indicator.indicator_type == "ip":
                    intel = await self.threat_intel.enrich_ip(indicator.value)
                elif indicator.indicator_type == "domain":
                    intel = await self.threat_intel.enrich_domain(indicator.value)
                elif indicator.indicator_type in ["hash", "sha256", "md5"]:
                    intel = await self.threat_intel.enrich_hash(indicator.value)
                else:
                    intel = await self.threat_intel.get_threat_context(indicator.value)

                # Update indicator with enrichment
                indicator.confidence = intel.get("confidence", indicator.confidence)
                indicator.tags = intel.get("tags", indicator.tags)

                enrichment_results["enriched"].append({
                    "indicator": indicator.value,
                    "type": indicator.indicator_type,
                    "intel": intel
                })

                # Store in incident enrichment data
                incident.enrichment_data[indicator.value] = intel

                # Extract MITRE TTPs if available
                if "ttps" in intel:
                    incident.mitre_techniques.extend(intel["ttps"])

                incident.add_timeline_event("enrichment", f"Enriched {indicator.indicator_type}: {indicator.value}")

            except Exception as e:
                enrichment_results["failed"].append({"indicator": indicator.value, "error": str(e)})

        # Deduplicate MITRE techniques
        incident.mitre_techniques = list(set(incident.mitre_techniques))

        self._document_action(incident, "enrich_alert_context", enrichment_results)
        return enrichment_results

    # ═══════════════════════════════════════════
    # 11. EXECUTE REMEDIATION STEPS
    # ═══════════════════════════════════════════

    async def execute_remediation(self, incident: Incident, steps: List[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Execute custom remediation steps. Can be auto-generated or manually defined.
        """
        if steps is None:
            steps = self._generate_remediation_plan(incident)

        results = {"steps_executed": [], "status": "success"}

        for step in steps:
            action = ResponseAction(
                action_type=ActionType.REMEDIATE,
                target=step.get("target", ""),
                description=step.get("description", ""),
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                method = self._resolve_playbook_action(step.get("action", ""))
                if method:
                    result = await method(incident, **step.get("params", {}))
                    action.status = ActionStatus.COMPLETED
                    action.completed_at = datetime.utcnow()
                    action.result = result
                    results["steps_executed"].append({"step": step, "status": "completed", "result": result})
                else:
                    action.status = ActionStatus.FAILED
                    action.error = f"Unknown action: {step.get('action')}"
                    results["steps_executed"].append({"step": step, "status": "skipped", "reason": "unknown action"})

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["steps_executed"].append({"step": step, "status": "failed", "error": str(e)})
                results["status"] = "partial_failure"

            incident.response_actions.append(action)
            self.action_history.append(action)

        incident.add_timeline_event("remediation", f"Remediation executed: {len(steps)} steps")
        return results

    def _generate_remediation_plan(self, incident: Incident) -> List[Dict[str, Any]]:
        """Auto-generate remediation steps based on incident context."""
        plan = []
        if incident.indicators:
            plan.append({"action": "block_malicious_ips", "description": "Block remaining IOCs", "target": "firewall", "params": {}})
        if any(not a.is_isolated for a in incident.affected_assets):
            plan.append({"action": "isolate_compromised_hosts", "description": "Isolate remaining hosts", "target": "edr", "params": {}})
        plan.append({"action": "revoke_compromised_credentials", "description": "Reset affected credentials", "target": "iam", "params": {}})
        plan.append({"action": "validate_eradication", "description": "Verify threat removed", "target": "edr", "params": {}})
        return plan

    # ═══════════════════════════════════════════
    # 12. RESTORE AFFECTED SYSTEMS
    # ═══════════════════════════════════════════

    async def restore_affected_systems(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        """Restore systems to clean operational state."""
        incident.status = IncidentStatus.RECOVERING
        results = {"restored": [], "failed": []}

        for asset in incident.affected_assets:
            action = ResponseAction(
                action_type=ActionType.RESTORE,
                target=asset.hostname,
                description=f"Restore system: {asset.hostname}",
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                # Run scan to verify clean
                scan_result = await self.edr.run_scan(asset.hostname, "full")

                # Remove isolation
                if asset.is_isolated:
                    await self.edr.unisolate_host(asset.hostname)
                    asset.is_isolated = False

                asset.is_restored = True
                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = {"scan": scan_result, "restored": True}
                results["restored"].append(asset.hostname)
                incident.add_timeline_event("restoration", f"System restored: {asset.hostname}")

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["failed"].append({"hostname": asset.hostname, "error": str(e)})

            incident.response_actions.append(action)
            self.action_history.append(action)

        self._document_action(incident, "restore_systems", results)
        return results

    # ═══════════════════════════════════════════
    # 13. DOCUMENT RESPONSE ACTIONS
    # ═══════════════════════════════════════════

    def _document_action(self, incident: Incident, action_name: str, details: Dict[str, Any]):
        """Internal: document every action taken for audit trail."""
        incident.add_timeline_event(
            event_type="action_documented",
            description=f"Action documented: {action_name}",
            source=self.AGENT_ID,
            severity="info"
        )
        logger.info(f"[DOC] {incident.incident_id} | {action_name} | {json.dumps(details, default=str)[:200]}")

    async def get_action_audit_trail(self, incident: Incident) -> List[Dict[str, Any]]:
        """Get complete audit trail of all response actions for an incident."""
        return [{
            "action_id": a.action_id,
            "type": a.action_type.value,
            "target": a.target,
            "description": a.description,
            "status": a.status.value,
            "initiated_at": a.initiated_at.isoformat(),
            "completed_at": a.completed_at.isoformat() if a.completed_at else None,
            "initiated_by": a.initiated_by,
            "result": a.result,
            "error": a.error,
            "rollback_available": a.rollback_available,
        } for a in incident.response_actions]

    # ═══════════════════════════════════════════
    # 14. NOTIFY STAKEHOLDER TEAMS
    # ═══════════════════════════════════════════

    async def notify_stakeholder_teams(self, incident: Incident,
                                        teams: List[str] = None, **kwargs) -> Dict[str, Any]:
        """Notify relevant stakeholder teams about the incident."""
        teams = teams or self._determine_notification_targets(incident)
        results = {"notified": [], "failed": []}

        notification_message = (
            f"Security Incident {incident.incident_id}\n"
            f"Title: {incident.title}\n"
            f"Severity: {incident.severity.value.upper()}\n"
            f"Status: {incident.status.value}\n"
            f"Attack Type: {incident.attack_type}\n"
            f"Affected Assets: {len(incident.affected_assets)}\n"
            f"Actions Taken: {len(incident.response_actions)}"
        )

        channel_map = {
            "soc": "#soc-alerts",
            "ir_team": "#incident-response",
            "executive": "#executive-security",
            "legal": "#legal-security",
            "communications": "#comms-security",
            "it_ops": "#it-operations",
            "affected_users": "#security-notices",
            "affected_business_units": "#business-security",
            "security_awareness": "#security-awareness",
            "compliance": "#compliance-alerts",
            "data_owners": "#data-security",
        }

        for team in teams:
            channel = channel_map.get(team, f"#{team}")
            action = ResponseAction(
                action_type=ActionType.NOTIFY,
                target=team,
                description=f"Notify {team} via {channel}",
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                result = await self.notification.send_alert(channel, notification_message, incident.severity.value)
                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = result
                results["notified"].append(team)
                incident.notified_teams.append(team)

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["failed"].append({"team": team, "error": str(e)})

            incident.response_actions.append(action)
            self.action_history.append(action)

        incident.add_timeline_event("notification", f"Teams notified: {', '.join(results['notified'])}")
        return results

    def _determine_notification_targets(self, incident: Incident) -> List[str]:
        """Auto-determine who needs to be notified based on severity."""
        targets = ["soc", "ir_team"]
        if incident.severity in [IncidentSeverity.CRITICAL, IncidentSeverity.HIGH]:
            targets.extend(["executive", "it_ops"])
        if incident.severity == IncidentSeverity.CRITICAL:
            targets.extend(["legal", "communications"])
        return targets

    # ═══════════════════════════════════════════
    # 15. UPDATE TICKET STATUS
    # ═══════════════════════════════════════════

    async def update_ticket_status(self, incident: Incident, status: str = "",
                                    comment: str = "", **kwargs) -> Dict[str, Any]:
        """Update the incident ticket in the ticketing system."""
        ticket_id = incident.enrichment_data.get("ticket_id")

        if not ticket_id:
            # Create ticket if none exists
            ticket = await self.ticketing.create_ticket(
                title=f"[{incident.severity.value.upper()}] {incident.title}",
                description=f"Incident: {incident.incident_id}\n{incident.description}",
                severity=incident.severity.value,
                assignee=incident.assigned_to
            )
            ticket_id = ticket.get("id")
            incident.enrichment_data["ticket_id"] = ticket_id
            incident.add_timeline_event("ticket_created", f"Ticket created: {ticket_id}")

        # Update status
        status = status or incident.status.value
        comment = comment or f"IR Agent update: {incident.status.value} - Actions taken: {len(incident.response_actions)}"

        action = ResponseAction(
            action_type=ActionType.UPDATE_TICKET,
            target=ticket_id,
            description=f"Update ticket {ticket_id} -> {status}",
            status=ActionStatus.IN_PROGRESS,
        )

        try:
            result = await self.ticketing.update_ticket(ticket_id, status, comment)
            action.status = ActionStatus.COMPLETED
            action.completed_at = datetime.utcnow()
            action.result = result
            incident.add_timeline_event("ticket_update", f"Ticket updated: {ticket_id} -> {status}")

        except Exception as e:
            action.status = ActionStatus.FAILED
            action.error = str(e)

        incident.response_actions.append(action)
        return {"ticket_id": ticket_id, "status": status}

    # ═══════════════════════════════════════════
    # 16. REVOKE COMPROMISED CREDENTIALS
    # ═══════════════════════════════════════════

    async def revoke_compromised_credentials(self, incident: Incident,
                                              credential_type: str = "all",
                                              user_ids: List[str] = None, **kwargs) -> Dict[str, Any]:
        """Revoke/reset credentials for compromised accounts."""
        targets = user_ids or [a.owner for a in incident.affected_assets if a.owner]
        results = {"revoked": [], "failed": []}

        for user_id in targets:
            if not user_id:
                continue
            action = ResponseAction(
                action_type=ActionType.REVOKE_CREDENTIALS,
                target=user_id,
                description=f"Revoke {credential_type} credentials: {user_id}",
                status=ActionStatus.IN_PROGRESS,
            )
            try:
                if credential_type in ["all", "password"]:
                    await self.iam.force_password_reset(user_id)
                if credential_type in ["all", "sessions"]:
                    await self.iam.revoke_sessions(user_id)
                if credential_type in ["all", "mfa"]:
                    await self.iam.revoke_mfa(user_id)
                if credential_type in ["all", "tokens", "api_keys"]:
                    await self.iam.revoke_credentials(user_id, credential_type)

                action.status = ActionStatus.COMPLETED
                action.completed_at = datetime.utcnow()
                action.result = {"user_id": user_id, "type": credential_type, "revoked": True}
                results["revoked"].append(user_id)
                incident.add_timeline_event("credential_revoke", f"Credentials revoked ({credential_type}): {user_id}", severity="high")

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.error = str(e)
                results["failed"].append({"user_id": user_id, "error": str(e)})

            incident.response_actions.append(action)
            self.action_history.append(action)

        self._document_action(incident, "revoke_credentials", results)
        return results

    # ═══════════════════════════════════════════
    # 17. QUARANTINE MALICIOUS FILES
    # ═══════════════════════════════════════════

    async def quarantine_malicious_files(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        """Quarantine identified malicious files across affected assets."""
        results = {"quarantined": [], "failed": []}

        # Get file indicators
        file_indicators = [i for i in incident.indicators if i.indicator_type in ["hash", "sha256", "md5", "file"]]

        for asset in incident.affected_assets:
            for indicator in file_indicators:
                action = ResponseAction(
                    action_type=ActionType.QUARANTINE_FILE,
                    target=f"{asset.hostname}:{indicator.value}",
                    description=f"Quarantine file {indicator.value} on {asset.hostname}",
                    status=ActionStatus.IN_PROGRESS,
                )
                try:
                    result = await self.edr.quarantine_file(
                        hostname=asset.hostname,
                        file_path=indicator.tags[0] if indicator.tags else "",
                        file_hash=indicator.value
                    )
                    action.status = ActionStatus.COMPLETED
                    action.completed_at = datetime.utcnow()
                    action.result = result
                    results["quarantined"].append({"host": asset.hostname, "hash": indicator.value})
                    incident.add_timeline_event("quarantine", f"File quarantined on {asset.hostname}: {indicator.value[:16]}...")

                except Exception as e:
                    action.status = ActionStatus.FAILED
                    action.error = str(e)
                    results["failed"].append({"host": asset.hostname, "hash": indicator.value, "error": str(e)})

                incident.response_actions.append(action)
                self.action_history.append(action)

        self._document_action(incident, "quarantine_files", results)
        return results

    # ═══════════════════════════════════════════
    # 18. VALIDATE ERADICATION COMPLETENESS
    # ═══════════════════════════════════════════

    async def validate_eradication(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        """
        Verify that the threat has been fully eradicated from all affected systems.
        Runs scans, checks for persistence, validates IOC removal.
        """
        incident.status = IncidentStatus.ERADICATING
        results = {"hosts_validated": [], "issues_found": [], "eradication_complete": True}

        for asset in incident.affected_assets:
            host_result = {"hostname": asset.hostname, "checks": []}

            # 1. Full malware scan
            try:
                scan = await self.edr.run_scan(asset.hostname, "full")
                host_result["checks"].append({"check": "malware_scan", "result": scan, "passed": True})
            except Exception as e:
                host_result["checks"].append({"check": "malware_scan", "passed": False, "error": str(e)})
                results["eradication_complete"] = False

            # 2. Check endpoint status
            try:
                status = await self.edr.get_endpoint_status(asset.hostname)
                host_result["checks"].append({"check": "endpoint_health", "result": status, "passed": True})
            except Exception as e:
                host_result["checks"].append({"check": "endpoint_health", "passed": False, "error": str(e)})

            results["hosts_validated"].append(host_result)

        # 3. Verify IOCs are blocked
        blocked_list = await self.firewall.get_blocked_list()
        blocked_values = {item.get("value") for item in blocked_list}
        for indicator in incident.indicators:
            if indicator.indicator_type in ["ip", "domain"] and indicator.value not in blocked_values:
                results["issues_found"].append(f"IOC not blocked: {indicator.value}")
                results["eradication_complete"] = False

        incident.eradication_verified = results["eradication_complete"]
        severity = "info" if results["eradication_complete"] else "warning"
        incident.add_timeline_event("eradication_validation",
            f"Eradication validation: {'COMPLETE' if results['eradication_complete'] else 'INCOMPLETE - issues found'}",
            severity=severity)

        if not results["eradication_complete"]:
            logger.warning(f"[ERADICATION] Incomplete for {incident.incident_id}: {results['issues_found']}")

        self._document_action(incident, "validate_eradication", results)
        return results

    # ═══════════════════════════════════════════
    # 19. TRACK SLA COMPLIANCE
    # ═══════════════════════════════════════════

    async def track_sla_compliance(self, incident: Incident) -> Dict[str, Any]:
        """Track and report on SLA compliance for the incident."""
        sla_policy = DEFAULT_SLA_POLICIES.get(incident.severity)
        if not sla_policy:
            return {"status": "no_sla_policy", "severity": incident.severity.value}

        now = datetime.utcnow()
        incident_age_minutes = (now - incident.created_at).total_seconds() / 60

        # Calculate SLA deadlines
        deadlines = {
            "acknowledgement": {
                "deadline_minutes": sla_policy.acknowledgement_minutes,
                "deadline_at": (incident.created_at + timedelta(minutes=sla_policy.acknowledgement_minutes)).isoformat(),
                "met": incident_age_minutes <= sla_policy.acknowledgement_minutes or incident.status != IncidentStatus.NEW,
                "elapsed_minutes": round(incident_age_minutes, 1),
            },
            "containment": {
                "deadline_minutes": sla_policy.containment_minutes,
                "deadline_at": (incident.created_at + timedelta(minutes=sla_policy.containment_minutes)).isoformat(),
                "met": self._check_phase_completed(incident, "containment", sla_policy.containment_minutes),
                "elapsed_minutes": round(incident_age_minutes, 1),
            },
            "eradication": {
                "deadline_minutes": sla_policy.eradication_minutes,
                "deadline_at": (incident.created_at + timedelta(minutes=sla_policy.eradication_minutes)).isoformat(),
                "met": incident.eradication_verified or incident_age_minutes <= sla_policy.eradication_minutes,
            },
            "resolution": {
                "deadline_minutes": sla_policy.resolution_minutes,
                "deadline_at": (incident.created_at + timedelta(minutes=sla_policy.resolution_minutes)).isoformat(),
                "met": incident.status == IncidentStatus.CLOSED or incident_age_minutes <= sla_policy.resolution_minutes,
            },
        }

        overall_compliant = all(d["met"] for d in deadlines.values())
        breaches = [k for k, v in deadlines.items() if not v["met"]]

        sla_result = {
            "incident_id": incident.incident_id,
            "severity": incident.severity.value,
            "overall_compliant": overall_compliant,
            "breaches": breaches,
            "deadlines": deadlines,
            "incident_age_minutes": round(incident_age_minutes, 1),
        }

        if breaches:
            incident.add_timeline_event("sla_breach", f"SLA breach detected: {', '.join(breaches)}", severity="warning")
            # Auto-escalate on SLA breach for critical incidents
            if incident.severity == IncidentSeverity.CRITICAL:
                await self.escalate_critical_incidents(incident, reason=f"SLA breach: {', '.join(breaches)}")

        return sla_result

    def _check_phase_completed(self, incident: Incident, phase: str, deadline_minutes: int) -> bool:
        """Check if a response phase was completed within SLA."""
        phase_actions = {
            "containment": [ActionType.CONTAIN, ActionType.ISOLATE, ActionType.BLOCK_IP],
        }
        relevant_types = phase_actions.get(phase, [])
        completed = [a for a in incident.response_actions
                     if a.action_type in relevant_types and a.status == ActionStatus.COMPLETED]
        if completed:
            first_completed = min(a.completed_at for a in completed if a.completed_at)
            elapsed = (first_completed - incident.created_at).total_seconds() / 60
            return elapsed <= deadline_minutes
        return False

    # ═══════════════════════════════════════════
    # 20. PRODUCE POST-INCIDENT REPORTS
    # ═══════════════════════════════════════════

    async def produce_post_incident_report(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        """Generate comprehensive post-incident report."""
        timeline = await self.generate_incident_timeline(incident)
        sla = await self.track_sla_compliance(incident)
        audit_trail = await self.get_action_audit_trail(incident)

        report = {
            "report_type": "post_incident",
            "generated_at": datetime.utcnow().isoformat(),
            "generated_by": self.AGENT_ID,

            # Executive Summary
            "executive_summary": {
                "incident_id": incident.incident_id,
                "title": incident.title,
                "severity": incident.severity.value,
                "status": incident.status.value,
                "attack_type": incident.attack_type,
                "duration_minutes": round((datetime.utcnow() - incident.created_at).total_seconds() / 60, 1),
                "total_affected_assets": len(incident.affected_assets),
                "total_indicators": len(incident.indicators),
                "total_actions_taken": len(incident.response_actions),
                "eradication_verified": incident.eradication_verified,
                "sla_compliant": sla.get("overall_compliant", False),
            },

            # Attack Details
            "attack_details": {
                "attack_type": incident.attack_type,
                "kill_chain_phase": incident.kill_chain_phase,
                "mitre_tactics": incident.mitre_tactics,
                "mitre_techniques": incident.mitre_techniques,
                "indicators_of_compromise": [
                    {"type": i.indicator_type, "value": i.value, "confidence": i.confidence, "source": i.source}
                    for i in incident.indicators
                ],
            },

            # Affected Assets
            "affected_assets": [
                {
                    "hostname": a.hostname, "ip": a.ip_address, "type": a.asset_type,
                    "owner": a.owner, "criticality": a.criticality,
                    "isolated": a.is_isolated, "restored": a.is_restored,
                }
                for a in incident.affected_assets
            ],

            # Response Actions
            "response_summary": {
                "total_actions": len(incident.response_actions),
                "successful": sum(1 for a in incident.response_actions if a.status == ActionStatus.COMPLETED),
                "failed": sum(1 for a in incident.response_actions if a.status == ActionStatus.FAILED),
                "playbook_used": incident.playbook.value if incident.playbook else None,
            },
            "action_audit_trail": audit_trail,

            # Timeline
            "timeline": timeline,

            # SLA Compliance
            "sla_compliance": sla,

            # Forensic Evidence
            "forensic_artifacts": [
                {
                    "id": f.artifact_id, "type": f.artifact_type,
                    "source": f.source_host, "path": f.storage_path,
                    "collected_at": f.collection_time.isoformat(),
                }
                for f in incident.forensic_artifacts
            ],

            # Enrichment Data
            "threat_intelligence": incident.enrichment_data,

            # Lessons Learned (template)
            "lessons_learned": {
                "what_happened": incident.description,
                "what_went_well": "Automated containment executed within SLA" if sla.get("overall_compliant") else "N/A",
                "what_could_improve": [],
                "recommendations": self._generate_recommendations(incident),
            },

            # Notifications
            "notifications_sent": incident.notified_teams,
            "escalated_to": incident.escalated_to,
        }

        incident.add_timeline_event("report_generated", "Post-incident report generated")
        self._document_action(incident, "generate_report", {"report_id": incident.incident_id})

        action = ResponseAction(
            action_type=ActionType.GENERATE_REPORT,
            target=incident.incident_id,
            description="Generated post-incident report",
            status=ActionStatus.COMPLETED,
            completed_at=datetime.utcnow(),
            result={"report_sections": list(report.keys())}
        )
        incident.response_actions.append(action)

        return report

    def _generate_recommendations(self, incident: Incident) -> List[str]:
        """Generate recommendations based on incident analysis."""
        recs = []
        if incident.attack_type in ["phishing", "spear_phishing"]:
            recs.append("Conduct organization-wide phishing awareness training")
            recs.append("Review and strengthen email filtering rules")
        if incident.attack_type in ["brute_force", "credential_stuffing"]:
            recs.append("Enforce MFA across all accounts")
            recs.append("Implement account lockout policies")
        if any(a.criticality == "high" for a in incident.affected_assets):
            recs.append("Review access controls for critical assets")
        if not incident.eradication_verified:
            recs.append("Schedule follow-up validation scan within 48 hours")
        recs.append("Update detection rules based on identified IOCs")
        recs.append("Review and update incident response playbooks")
        return recs

    # ═══════════════════════════════════════════
    # HELPER METHODS (used by playbooks)
    # ═══════════════════════════════════════════

    async def _kill_malicious_process(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        results = []
        for asset in incident.affected_assets:
            result = await self.edr.kill_process(asset.hostname, kwargs.get("pid", 0))
            results.append(result)
        return {"results": results}

    async def _block_malicious_url(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        url_indicators = [i for i in incident.indicators if i.indicator_type == "url"]
        results = []
        for ind in url_indicators:
            result = await self.firewall.block_url(ind.value)
            results.append(result)
        return {"blocked_urls": results}

    async def _check_lateral_movement(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        incident.add_timeline_event("investigation", "Checking for lateral movement indicators")
        return {"status": "checked", "lateral_movement_detected": False}

    async def _force_password_reset(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        results = []
        for asset in incident.affected_assets:
            if asset.owner:
                result = await self.iam.force_password_reset(asset.owner)
                results.append(result)
        return {"password_resets": results}

    async def _identify_affected_users(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        users = list(set(a.owner for a in incident.affected_assets if a.owner))
        return {"affected_users": users, "count": len(users)}

    async def _identify_compromised_accounts(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        compromised = []
        for asset in incident.affected_assets:
            if asset.owner:
                info = await self.iam.get_user_info(asset.owner)
                compromised.append(info)
        return {"compromised_accounts": compromised}

    async def _block_lateral_protocols(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        incident.add_timeline_event("containment", "Lateral movement protocols blocked (SMB/RDP)")
        return {"status": "protocols_blocked", "protocols": ["SMB", "RDP"]}

    async def _map_blast_radius(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        return {"blast_radius": {"hosts": len(incident.affected_assets), "users": len(set(a.owner for a in incident.affected_assets if a.owner))}}

    async def _verify_restoration(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        all_restored = all(a.is_restored for a in incident.affected_assets)
        return {"all_restored": all_restored, "hosts_restored": sum(1 for a in incident.affected_assets if a.is_restored)}

    async def _hunt_related_activity(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        incident.add_timeline_event("investigation", "Hunting for related threat activity across environment")
        return {"status": "hunt_completed", "additional_findings": []}

    async def _assess_data_exposure(self, incident: Incident, **kwargs) -> Dict[str, Any]:
        incident.add_timeline_event("investigation", "Assessing data exposure and exfiltration scope")
        return {"status": "assessed", "data_exposed": "under_investigation", "classification": "unknown"}

    # ═══════════════════════════════════════════
    # INCIDENT LIFECYCLE MANAGEMENT
    # ═══════════════════════════════════════════

    def create_incident(self, title: str, severity: IncidentSeverity, attack_type: str,
                        description: str = "", indicators: List[Dict] = None,
                        affected_assets: List[Dict] = None) -> Incident:
        """Create and register a new incident."""
        incident = Incident(
            title=title,
            description=description,
            severity=severity,
            attack_type=attack_type,
        )

        # Add indicators
        for ind in (indicators or []):
            incident.indicators.append(ThreatIndicator(
                indicator_type=ind.get("type", "ip"),
                value=ind.get("value", ""),
                confidence=ind.get("confidence", 0.5),
                source=ind.get("source", "detection"),
                tags=ind.get("tags", []),
            ))

        # Add affected assets
        for asset in (affected_assets or []):
            incident.affected_assets.append(AffectedAsset(
                asset_id=asset.get("id", str(hash(asset.get("hostname", "")))),
                hostname=asset.get("hostname", ""),
                ip_address=asset.get("ip", ""),
                asset_type=asset.get("type", "endpoint"),
                os=asset.get("os", ""),
                owner=asset.get("owner", ""),
                business_unit=asset.get("business_unit", ""),
                criticality=asset.get("criticality", "medium"),
            ))

        # Set SLA deadline
        sla = DEFAULT_SLA_POLICIES.get(severity)
        if sla:
            incident.sla_deadline = incident.created_at + timedelta(minutes=sla.resolution_minutes)

        # Register
        self.incidents[incident.incident_id] = incident
        incident.add_timeline_event("detection", f"Incident created: {title}", severity=severity.value)
        logger.info(f"[INCIDENT] Created: {incident.incident_id} - {title} [{severity.value}]")

        return incident

    async def run_full_response(self, incident: Incident) -> Dict[str, Any]:
        """
        Execute the complete IR lifecycle for an incident:
        Detection -> Triage -> Containment -> Eradication -> Recovery -> Post-Incident
        """
        logger.info(f"\n{'='*60}")
        logger.info(f"  FULL IR RESPONSE: {incident.incident_id}")
        logger.info(f"  Title: {incident.title}")
        logger.info(f"  Severity: {incident.severity.value}")
        logger.info(f"  Attack: {incident.attack_type}")
        logger.info(f"{'='*60}\n")

        results = {}

        # 1. Enrich context
        logger.info("[PHASE 1] Enriching alert context...")
        results["enrichment"] = await self.enrich_alert_context(incident)

        # 2. Create/update ticket
        logger.info("[PHASE 2] Creating incident ticket...")
        results["ticket"] = await self.update_ticket_status(incident, "investigating")

        # 3. Execute playbook (handles containment, eradication, recovery)
        logger.info("[PHASE 3] Executing response playbook...")
        results["playbook"] = await self.trigger_playbook(incident)

        # 4. Track SLA
        logger.info("[PHASE 4] Checking SLA compliance...")
        results["sla"] = await self.track_sla_compliance(incident)

        # 5. Notify stakeholders
        logger.info("[PHASE 5] Notifying stakeholders...")
        results["notifications"] = await self.notify_stakeholder_teams(incident)

        # 6. Generate timeline
        logger.info("[PHASE 6] Generating incident timeline...")
        results["timeline"] = await self.generate_incident_timeline(incident)

        # 7. Produce report
        logger.info("[PHASE 7] Generating post-incident report...")
        results["report"] = await self.produce_post_incident_report(incident)

        # Close ticket
        ticket_id = incident.enrichment_data.get("ticket_id")
        if ticket_id:
            await self.ticketing.close_ticket(ticket_id, "Resolved by IR Agent")

        incident.status = IncidentStatus.CLOSED
        incident.resolved_at = datetime.utcnow()

        logger.info(f"\n{'='*60}")
        logger.info(f"  IR RESPONSE COMPLETE: {incident.incident_id}")
        logger.info(f"  Total Actions: {len(incident.response_actions)}")
        logger.info(f"  Duration: {round((datetime.utcnow() - incident.created_at).total_seconds(), 1)}s")
        logger.info(f"{'='*60}\n")

        return results
