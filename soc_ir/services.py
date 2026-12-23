"""Service layer: incident lifecycle, IOC store, playbook checklists,
SLA/escalation evaluation and dashboard statistics.

All business rules live here so the REST API and CLI stay thin.
`now` is injectable everywhere time matters, which keeps SLA tests
deterministic.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime

from . import playbooks as playbook_module
from .db import Repository
from .errors import ConflictError, InvalidTransitionError, NotFoundError, ValidationError
from .ioc import validate_ioc_payload
from .models import (ALLOWED_TRANSITIONS, IOC, Incident, PlaybookRun, Severity,
                     Status, TimelineEvent, iso, utcnow, validate_incident_payload)
from .sla import ESCALATION_ACTIONS, sla_deadlines, sla_status


class IncidentService:
    def __init__(self, repo: Repository, sla_table: dict | None = None):
        self.repo = repo
        self.sla_table = sla_table

    # -- helpers ----------------------------------------------------------
    def _require(self, incident_id: str) -> Incident:
        incident = self.repo.get_incident(incident_id)
        if incident is None:
            raise NotFoundError(f"incident not found: {incident_id}")
        return incident

    def _event(self, incident: Incident, actor: str, kind: str,
               message: str, now: datetime) -> TimelineEvent:
        return self.repo.insert_event(TimelineEvent(
            id=None, incident_id=incident.id, at=now, actor=actor,
            kind=kind, message=message))

    @staticmethod
    def _actor(actor) -> str:
        actor = str(actor or "").strip()
        if not (2 <= len(actor) <= 80):
            raise ValidationError("actor must be 2-80 characters")
        return actor

    # -- incidents ----------------------------------------------------------
    def create_incident(self, payload: dict, now: datetime | None = None) -> Incident:
        now = now or utcnow()
        data = validate_incident_payload(payload)
        due_ack, due_resolve = sla_deadlines(data["severity"], now, self.sla_table)
        incident = Incident(
            id=self.repo.next_incident_id(now.year),
            title=data["title"], description=data["description"],
            severity=data["severity"], status=Status.NEW,
            category=data["category"], source=data["source"],
            reporter=data["reporter"], assignee=data["assignee"],
            affected_assets=data["affected_assets"], tags=data["tags"],
            created_at=now, updated_at=now,
            due_ack_at=due_ack, due_resolve_at=due_resolve)
        self.repo.insert_incident(incident)
        self._event(incident, data["reporter"], "created",
                    f"Incident created ({incident.severity.priority_label} "
                    f"{incident.severity.value}, {incident.category}) via {incident.source}.",
                    now)
        if incident.assignee:
            self._event(incident, data["reporter"], "assigned",
                        f"Assigned to {incident.assignee}.", now)
        return incident

    def get_incident(self, incident_id: str) -> Incident:
        return self._require(incident_id)

    def list_incidents(self, *, triage_order: bool = False, **filters) -> list[Incident]:
        incidents = self.repo.list_incidents(**filters)
        if triage_order:
            incidents.sort(key=lambda i: (i.severity.rank, i.created_at))
        return incidents

    def transition(self, incident_id: str, new_status: str, actor: str,
                   note: str = "", now: datetime | None = None) -> Incident:
        now = now or utcnow()
        actor = self._actor(actor)
        incident = self._require(incident_id)
        try:
            target = Status(str(new_status).lower())
        except ValueError:
            raise ValidationError(
                f"status must be one of {[s.value for s in Status]}") from None
        if target is incident.status:
            raise InvalidTransitionError(
                f"incident is already {target.value}")
        if target not in ALLOWED_TRANSITIONS[incident.status]:
            allowed = sorted(s.value for s in ALLOWED_TRANSITIONS[incident.status])
            raise InvalidTransitionError(
                f"cannot move {incident.status.value} -> {target.value}; "
                f"allowed: {allowed}")
        previous = incident.status
        incident.status = target
        incident.updated_at = now
        if target is Status.TRIAGED and incident.acknowledged_at is None:
            incident.acknowledged_at = now
        if target is Status.RECOVERED and incident.resolved_at is None:
            incident.resolved_at = now
        if target is Status.CLOSED:
            incident.closed_at = now
            if incident.resolved_at is None:
                incident.resolved_at = now
        if previous is Status.CLOSED:  # reopening clears closure markers
            incident.closed_at = None
            incident.resolved_at = None
        self.repo.update_incident(incident)
        message = f"Status {previous.value} -> {target.value}."
        if note.strip():
            message += f" {note.strip()[:500]}"
        self._event(incident, actor, "status_change", message, now)
        return incident

    def assign(self, incident_id: str, assignee: str | None, actor: str,
               now: datetime | None = None) -> Incident:
        now = now or utcnow()
        actor = self._actor(actor)
        incident = self._require(incident_id)
        if assignee is not None:
            assignee = self._actor(assignee)
        incident.assignee = assignee
        incident.updated_at = now
        self.repo.update_incident(incident)
        self._event(incident, actor, "assigned",
                    f"Assigned to {assignee}." if assignee else "Unassigned.", now)
        return incident

    def change_severity(self, incident_id: str, severity: str, actor: str,
                        now: datetime | None = None) -> Incident:
        """Re-triage severity; SLA deadlines are recomputed from creation."""
        now = now or utcnow()
        actor = self._actor(actor)
        incident = self._require(incident_id)
        try:
            new_severity = Severity(str(severity).lower())
        except ValueError:
            raise ValidationError(
                f"severity must be one of {[s.value for s in Severity]}") from None
        old = incident.severity
        incident.severity = new_severity
        incident.due_ack_at, incident.due_resolve_at = sla_deadlines(
            new_severity, incident.created_at, self.sla_table)
        incident.updated_at = now
        self.repo.update_incident(incident)
        self._event(incident, actor, "severity_change",
                    f"Severity {old.value} -> {new_severity.value}; SLA recomputed.", now)
        return incident

    def add_note(self, incident_id: str, actor: str, message: str,
                 now: datetime | None = None) -> TimelineEvent:
        now = now or utcnow()
        actor = self._actor(actor)
        incident = self._require(incident_id)
        message = str(message or "").strip()
        if not (3 <= len(message) <= 2000):
            raise ValidationError("note must be 3-2000 characters")
        incident.updated_at = now
        self.repo.update_incident(incident)
        return self._event(incident, actor, "note", message, now)

    def timeline(self, incident_id: str) -> list[TimelineEvent]:
        self._require(incident_id)
        return self.repo.list_events(incident_id)

    # -- IOCs ----------------------------------------------------------------
    def add_ioc(self, incident_id: str, payload: dict, actor: str = "soc-analyst",
                now: datetime | None = None) -> IOC:
        now = now or utcnow()
        actor = self._actor(actor)
        incident = self._require(incident_id)
        data = validate_ioc_payload(payload)
        existing = self.repo.find_ioc(incident_id, data["type"], data["value"])
        if existing is not None:
            raise ConflictError(
                f"IOC already recorded on this incident: {data['type']} {data['value']}")
        ioc = self.repo.insert_ioc(IOC(
            id=None, incident_id=incident_id, type=data["type"], value=data["value"],
            verdict=data["verdict"], confidence=data["confidence"],
            notes=data["notes"], first_seen_at=now))
        self._event(incident, actor, "ioc_added",
                    f"IOC added: {ioc.type} {ioc.value} "
                    f"(verdict {ioc.verdict}, confidence {ioc.confidence}).", now)
        return ioc

    def list_iocs(self, incident_id: str) -> list[IOC]:
        self._require(incident_id)
        return self.repo.list_iocs(incident_id)

    def correlate_ioc(self, value: str) -> list[str]:
        return self.repo.incidents_sharing_ioc(str(value).strip().lower())

    # -- playbooks -------------------------------------------------------------
    def start_playbook(self, incident_id: str, playbook_id: str | None = None,
                       actor: str = "soc-analyst",
                       now: datetime | None = None) -> PlaybookRun:
        now = now or utcnow()
        actor = self._actor(actor)
        incident = self._require(incident_id)
        if playbook_id is None:
            suggested = playbook_module.playbook_for_category(incident.category)
            if suggested is None:
                raise ValidationError(
                    f"no default playbook for category {incident.category}; "
                    "choose one explicitly")
            playbook_id = suggested["id"]
        playbook_module.get_playbook(playbook_id)  # raises NotFoundError
        for run in self.repo.list_runs(incident_id):
            if run.playbook_id == playbook_id and run.status == "in_progress":
                raise ConflictError(
                    f"playbook {playbook_id} is already in progress (run {run.id})")
        run = self.repo.insert_run(PlaybookRun(
            id=None, incident_id=incident_id, playbook_id=playbook_id,
            status="in_progress", steps=playbook_module.new_checklist(playbook_id),
            started_at=now))
        self._event(incident, actor, "playbook_started",
                    f"Playbook started: {playbook_id} (run {run.id}).", now)
        return run

    def complete_playbook_step(self, run_id: int, step_id: str, actor: str,
                               note: str = "", now: datetime | None = None) -> PlaybookRun:
        now = now or utcnow()
        actor = self._actor(actor)
        run = self.repo.get_run(run_id)
        if run is None:
            raise NotFoundError(f"playbook run not found: {run_id}")
        if run.status != "in_progress":
            raise ConflictError(f"playbook run {run_id} is {run.status}")
        run.steps = playbook_module.complete_step(
            run.steps, step_id, actor, iso(now), note)
        if playbook_module.checklist_complete(run.steps):
            run.status = "completed"
            run.completed_at = now
        self.repo.update_run(run)
        incident = self._require(run.incident_id)
        self._event(incident, actor, "playbook_step",
                    f"Playbook {run.playbook_id} step {step_id} completed "
                    f"({run.progress_percent}%).", now)
        if run.status == "completed":
            self._event(incident, actor, "playbook_completed",
                        f"Playbook {run.playbook_id} completed.", now)
        return run

    def list_runs(self, incident_id: str) -> list[PlaybookRun]:
        self._require(incident_id)
        return self.repo.list_runs(incident_id)

    # -- SLA / stats -------------------------------------------------------------
    def sla_for(self, incident_id: str, now: datetime | None = None) -> dict:
        now = now or utcnow()
        incident = self._require(incident_id)
        result = sla_status(incident, now)
        result["incident_id"] = incident.id
        result["severity"] = incident.severity.value
        result["status"] = incident.status.value
        result["due_ack_at"] = iso(incident.due_ack_at)
        result["due_resolve_at"] = iso(incident.due_resolve_at)
        result["escalation_action"] = ESCALATION_ACTIONS[result["escalation_level"]]
        return result

    def escalations(self, now: datetime | None = None) -> list[dict]:
        now = now or utcnow()
        out = []
        for incident in self.repo.list_incidents(limit=500):
            if not incident.is_open:
                continue
            result = sla_status(incident, now)
            if result["escalation_level"] > 0:
                out.append({"incident_id": incident.id, "title": incident.title,
                            "severity": incident.severity.value,
                            "assignee": incident.assignee, **result,
                            "action": ESCALATION_ACTIONS[result["escalation_level"]]})
        out.sort(key=lambda r: (-r["escalation_level"], r["incident_id"]))
        return out

    def dashboard_stats(self, now: datetime | None = None) -> dict:
        now = now or utcnow()
        incidents = self.repo.list_incidents(limit=500)
        by_status = Counter(i.status.value for i in incidents)
        by_severity = Counter(i.severity.value for i in incidents if i.is_open)
        by_category = Counter(i.category for i in incidents)
        ack_minutes = [(i.acknowledged_at - i.created_at).total_seconds() / 60
                       for i in incidents if i.acknowledged_at]
        resolve_minutes = [(i.resolved_at - i.created_at).total_seconds() / 60
                           for i in incidents if i.resolved_at]
        breached = sum(1 for i in incidents
                       if sla_status(i, now)["overall"] == "breached")
        return {
            "generated_at": iso(now),
            "total_incidents": len(incidents),
            "open_incidents": sum(1 for i in incidents if i.is_open),
            "closed_incidents": by_status.get("closed", 0),
            "unassigned_open": sum(1 for i in incidents
                                   if i.is_open and not i.assignee),
            "by_status": dict(sorted(by_status.items())),
            "open_by_severity": {s.value: by_severity.get(s.value, 0)
                                 for s in Severity},
            "by_category": dict(sorted(by_category.items())),
            "sla_breached": breached,
            "mean_time_to_acknowledge_minutes":
                round(sum(ack_minutes) / len(ack_minutes), 1) if ack_minutes else None,
            "mean_time_to_resolve_minutes":
                round(sum(resolve_minutes) / len(resolve_minutes), 1)
                if resolve_minutes else None,
            "escalations": self.escalations(now),
        }

    def incident_detail(self, incident_id: str, now: datetime | None = None) -> dict:
        incident = self._require(incident_id)
        return {
            "incident": incident.to_dict(),
            "sla": self.sla_for(incident_id, now),
            "iocs": [i.to_dict() for i in self.repo.list_iocs(incident_id)],
            "timeline": [e.to_dict() for e in self.repo.list_events(incident_id)],
            "playbook_runs": [r.to_dict() for r in self.repo.list_runs(incident_id)],
        }
