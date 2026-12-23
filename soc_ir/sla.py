"""SLA targets and escalation rules.

Targets are illustrative SOC defaults (acknowledge / resolve, minutes),
configurable via config file or environment. Escalation is advisory:
level 0 = on track, 1 = notify assignee, 2 = notify SOC lead,
3 = notify incident manager / on-call.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from .models import Incident, Severity, Status

DEFAULT_SLA_MINUTES: dict[Severity, tuple[int, int]] = {
    Severity.CRITICAL: (15, 240),      # ack 15m, resolve 4h
    Severity.HIGH: (60, 480),          # ack 1h, resolve 8h
    Severity.MEDIUM: (240, 1440),      # ack 4h, resolve 24h
    Severity.LOW: (1440, 4320),        # ack 24h, resolve 72h
}

AT_RISK_FRACTION = 0.75  # >=75% of the window elapsed with no ack/resolution


def sla_deadlines(severity: Severity, created_at: datetime,
                  targets: dict | None = None) -> tuple[datetime, datetime]:
    table = targets or DEFAULT_SLA_MINUTES
    ack_minutes, resolve_minutes = table[severity]
    return (created_at + timedelta(minutes=ack_minutes),
            created_at + timedelta(minutes=resolve_minutes))


def _window_state(created: datetime, due: datetime | None,
                  done_at: datetime | None, now: datetime) -> str:
    if due is None:
        return "unknown"
    if done_at is not None:
        return "met" if done_at <= due else "breached"
    if now > due:
        return "breached"
    total = (due - created).total_seconds()
    elapsed = (now - created).total_seconds()
    if total > 0 and elapsed / total >= AT_RISK_FRACTION:
        return "at_risk"
    return "on_track"


def sla_status(incident: Incident, now: datetime) -> dict:
    ack = _window_state(incident.created_at, incident.due_ack_at,
                        incident.acknowledged_at, now)
    resolve_done = incident.resolved_at or incident.closed_at
    resolve = _window_state(incident.created_at, incident.due_resolve_at,
                            resolve_done, now)
    if incident.status is Status.CLOSED:
        overall = "breached" if "breached" in (ack, resolve) else "met"
    elif "breached" in (ack, resolve):
        overall = "breached"
    elif "at_risk" in (ack, resolve):
        overall = "at_risk"
    else:
        overall = "on_track"
    return {"acknowledge": ack, "resolve": resolve, "overall": overall,
            "escalation_level": escalation_level(incident, now, overall)}


def escalation_level(incident: Incident, now: datetime,
                     overall: str | None = None) -> int:
    if incident.status is Status.CLOSED:
        return 0
    overall = overall or sla_status(incident, now)["overall"]
    if overall == "breached":
        # Critical/high breaches go straight to the incident manager.
        return 3 if incident.severity in (Severity.CRITICAL, Severity.HIGH) else 2
    if overall == "at_risk":
        return 2 if incident.severity is Severity.CRITICAL else 1
    if incident.assignee is None and incident.severity in (
            Severity.CRITICAL, Severity.HIGH):
        return 1  # unassigned P1/P2 needs a nudge even inside SLA
    return 0


ESCALATION_ACTIONS = {
    0: "No escalation required.",
    1: "Notify the assignee (or triage queue if unassigned).",
    2: "Notify the SOC lead and review resourcing.",
    3: "Notify the incident manager / on-call and open a comms channel.",
}
