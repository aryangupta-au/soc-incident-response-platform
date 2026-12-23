"""Structured defensive response playbooks and the checklist engine.

Each playbook is data (phases + steps + guidance), so new playbooks can
be added without touching engine code. Guidance is defensive only:
triage, containment, eradication, recovery and lessons learned, aligned
to the NIST SP 800-61 incident response lifecycle.
"""
from __future__ import annotations

from .errors import NotFoundError, ValidationError

PHASES = ("identify", "contain", "eradicate", "recover", "lessons")


def _step(step_id: str, phase: str, title: str, guidance: str,
          required: bool = True) -> dict:
    return {"step_id": step_id, "phase": phase, "title": title,
            "guidance": guidance, "required": required}


PLAYBOOKS: dict[str, dict] = {
    "phishing": {
        "id": "phishing",
        "name": "Phishing email response",
        "category": "phishing",
        "description": "Triage a reported phishing email, remove copies, "
                       "check for credential submission and reset exposed accounts.",
        "default_severity": "medium",
        "steps": [
            _step("ph-1", "identify", "Preserve the original email",
                  "Keep headers and the .eml file; record sender, subject, URLs and attachments as IOCs."),
            _step("ph-2", "identify", "Identify all recipients",
                  "Search the mail gateway for the same sender/subject/message ID."),
            _step("ph-3", "identify", "Check for clicks and replies",
                  "Review proxy/DNS and identity logs for users who opened links or attachments."),
            _step("ph-4", "contain", "Remove the email from mailboxes",
                  "Purge delivered copies via the mail platform; block sender domain at the gateway."),
            _step("ph-5", "contain", "Block malicious URLs/domains",
                  "Add defanged IOCs to web filtering and DNS block lists."),
            _step("ph-6", "eradicate", "Reset exposed credentials",
                  "Force password reset and revoke sessions/tokens for anyone who submitted credentials."),
            _step("ph-7", "eradicate", "Review mailbox rules",
                  "Check affected accounts for forwarding/auto-delete rules created by an attacker."),
            _step("ph-8", "recover", "Confirm accounts are clean",
                  "Verify MFA enrolment and watch sign-in logs for 7 days."),
            _step("ph-9", "lessons", "Send a staff awareness note",
                  "Share a short, blame-free summary and how to report suspicious email.", required=False),
            _step("ph-10", "lessons", "Record lessons learned",
                  "Note detection gaps (gateway rules, reporting delay) and raise improvement tickets."),
        ],
    },
    "brute-force": {
        "id": "brute-force",
        "name": "Brute-force / credential stuffing response",
        "category": "brute_force",
        "description": "Respond to repeated failed sign-ins against VPN, "
                       "remote access or cloud identity services.",
        "default_severity": "high",
        "steps": [
            _step("bf-1", "identify", "Confirm the pattern",
                  "Count failed attempts per account/source; distinguish brute force, password spray and a misconfigured service."),
            _step("bf-2", "identify", "Check for any successful sign-in",
                  "Correlate successes from the same sources; a success escalates severity immediately."),
            _step("bf-3", "contain", "Block or rate-limit source addresses",
                  "Apply firewall/WAF/identity-provider blocks; record source IPs as IOCs."),
            _step("bf-4", "contain", "Enforce MFA and lockout policy",
                  "Confirm MFA is enforced for targeted accounts and lockout thresholds are active."),
            _step("bf-5", "eradicate", "Reset targeted passwords",
                  "Reset passwords for accounts with successful or near-threshold attempts; revoke sessions."),
            _step("bf-6", "eradicate", "Disable dormant accounts",
                  "Disable unused accounts found during triage."),
            _step("bf-7", "recover", "Monitor authentication logs",
                  "Watch for renewed attempts from new sources for at least 72 hours."),
            _step("bf-8", "lessons", "Tune detection rules",
                  "Adjust SIEM thresholds so the pattern alerts earlier without excess noise."),
        ],
    },
    "malware": {
        "id": "malware",
        "name": "Malware infection response",
        "category": "malware",
        "description": "Isolate an infected endpoint, identify scope, "
                       "rebuild cleanly and verify no persistence remains.",
        "default_severity": "high",
        "steps": [
            _step("mw-1", "identify", "Record EDR alert details",
                  "Capture host, user, process tree, file hashes and network connections as IOCs."),
            _step("mw-2", "identify", "Determine scope",
                  "Hunt for the same hash/domain across the fleet before acting on one host only."),
            _step("mw-3", "contain", "Isolate the endpoint",
                  "Network-isolate via EDR; do not power off unless instructed, to preserve evidence."),
            _step("mw-4", "contain", "Block command-and-control indicators",
                  "Block malicious domains/IPs at DNS and firewall."),
            _step("mw-5", "eradicate", "Remove malware or rebuild",
                  "Prefer a clean rebuild from a known-good image for anything beyond commodity malware."),
            _step("mw-6", "eradicate", "Reset credentials used on the host",
                  "Reset passwords and revoke tokens for accounts signed in during the exposure window."),
            _step("mw-7", "recover", "Return host to service",
                  "Patch, re-enrol in EDR, and monitor closely for 7 days."),
            _step("mw-8", "lessons", "Close the entry point",
                  "Identify how it arrived (email, download, USB) and fix that control."),
        ],
    },
    "ransomware-readiness": {
        "id": "ransomware-readiness",
        "name": "Ransomware readiness & response",
        "category": "ransomware",
        "description": "Readiness checks plus first-hour actions if "
                       "encryption is detected. Recovery comes from tested backups.",
        "default_severity": "critical",
        "steps": [
            _step("rw-1", "identify", "Confirm encryption activity",
                  "Verify mass file changes/renames and any ransom note; photograph, do not delete."),
            _step("rw-2", "identify", "Declare a major incident",
                  "Notify the incident manager, leadership and insurer/legal contacts per policy."),
            _step("rw-3", "contain", "Isolate affected systems",
                  "Disconnect affected hosts/segments to stop spread; protect backup infrastructure first."),
            _step("rw-4", "contain", "Disable compromised accounts",
                  "Disable accounts used for lateral movement and revoke active sessions."),
            _step("rw-5", "eradicate", "Identify and close the entry point",
                  "Common paths: exposed remote access, phishing, unpatched edge devices."),
            _step("rw-6", "recover", "Restore from clean backups",
                  "Restore in priority order from offline/immutable backups verified clean; test before reconnecting."),
            _step("rw-7", "recover", "Rebuild identity trust",
                  "Reset privileged credentials and review admin group membership before full recovery."),
            _step("rw-8", "lessons", "Report and review",
                  "Consider reporting obligations (e.g. ACSC ReportCyber in Australia) and run a post-incident review."),
            _step("rw-9", "lessons", "Verify backup restore tests",
                  "Schedule regular restore tests; an untested backup is not a recovery plan.", required=False),
        ],
    },
}


def list_playbooks() -> list[dict]:
    return [{k: v for k, v in pb.items() if k != "steps"} |
            {"step_count": len(pb["steps"])} for pb in PLAYBOOKS.values()]


def get_playbook(playbook_id: str) -> dict:
    try:
        return PLAYBOOKS[playbook_id]
    except KeyError:
        raise NotFoundError(f"unknown playbook: {playbook_id}") from None


def playbook_for_category(category: str) -> dict | None:
    for playbook in PLAYBOOKS.values():
        if playbook["category"] == category:
            return playbook
    return None


def new_checklist(playbook_id: str) -> list[dict]:
    playbook = get_playbook(playbook_id)
    return [{**step, "done": False, "done_by": None, "done_at": None, "note": ""}
            for step in playbook["steps"]]


def complete_step(steps: list[dict], step_id: str, actor: str,
                  at_iso: str, note: str = "") -> list[dict]:
    if not actor or not actor.strip():
        raise ValidationError("actor is required to complete a step")
    found = False
    for step in steps:
        if step["step_id"] == step_id:
            if step["done"]:
                raise ValidationError(f"step {step_id} is already completed")
            step.update(done=True, done_by=actor.strip(), done_at=at_iso,
                        note=str(note).strip()[:500])
            found = True
    if not found:
        raise NotFoundError(f"unknown step: {step_id}")
    return steps


def checklist_complete(steps: list[dict]) -> bool:
    """A run completes when every required step is done."""
    return all(s["done"] for s in steps if s.get("required", True))


def validate_playbooks() -> list[str]:
    """Self-check used by tests: unique ids, known phases, ordered phases."""
    problems: list[str] = []
    for playbook in PLAYBOOKS.values():
        ids = [s["step_id"] for s in playbook["steps"]]
        if len(ids) != len(set(ids)):
            problems.append(f"{playbook['id']}: duplicate step ids")
        phase_order = [PHASES.index(s["phase"]) for s in playbook["steps"]
                       if s["phase"] in PHASES]
        if len(phase_order) != len(playbook["steps"]):
            problems.append(f"{playbook['id']}: unknown phase")
        elif phase_order != sorted(phase_order):
            problems.append(f"{playbook['id']}: steps out of phase order")
        if len(playbook["steps"]) < 6:
            problems.append(f"{playbook['id']}: too few steps")
    return problems
