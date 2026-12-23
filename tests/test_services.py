import unittest
from datetime import datetime, timedelta, timezone

from soc_ir.db import Repository
from soc_ir.errors import ConflictError, InvalidTransitionError, NotFoundError
from soc_ir.services import IncidentService

NOW = datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc)


def payload(**overrides):
    base = {"title": "Phishing email reported by finance team",
            "description": "Email impersonating payroll with a credential link.",
            "severity": "medium", "category": "phishing", "source": "user_report",
            "reporter": "demo-user", "assignee": "demo-analyst"}
    base.update(overrides)
    return base


class ServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.service = IncidentService(Repository(":memory:"))

    def create(self, **overrides):
        return self.service.create_incident(payload(**overrides), now=NOW)


class TestLifecycle(ServiceTestCase):
    def test_create_assigns_id_and_sla(self):
        incident = self.create()
        self.assertEqual(incident.id, "INC-2026-0001")
        self.assertEqual(incident.status.value, "new")
        self.assertEqual(incident.due_ack_at, NOW + timedelta(minutes=240))

    def test_ids_increment(self):
        self.assertEqual(self.create().id, "INC-2026-0001")
        self.assertEqual(self.create().id, "INC-2026-0002")

    def test_full_happy_path_lifecycle(self):
        incident = self.create()
        for status in ("triaged", "investigating", "contained",
                       "eradicated", "recovered", "closed"):
            incident = self.service.transition(
                incident.id, status, "demo-analyst",
                now=NOW + timedelta(hours=1))
        self.assertEqual(incident.status.value, "closed")
        self.assertIsNotNone(incident.acknowledged_at)
        self.assertIsNotNone(incident.resolved_at)
        self.assertIsNotNone(incident.closed_at)

    def test_invalid_transition_rejected(self):
        incident = self.create()
        with self.assertRaises(InvalidTransitionError):
            self.service.transition(incident.id, "contained", "demo-analyst", now=NOW)

    def test_same_status_rejected(self):
        incident = self.create()
        with self.assertRaises(InvalidTransitionError):
            self.service.transition(incident.id, "new", "demo-analyst", now=NOW)

    def test_unknown_status_rejected(self):
        incident = self.create()
        with self.assertRaises(Exception):
            self.service.transition(incident.id, "banana", "demo-analyst", now=NOW)

    def test_on_hold_and_resume(self):
        incident = self.create()
        self.service.transition(incident.id, "on_hold", "demo-analyst", now=NOW)
        resumed = self.service.transition(incident.id, "triaged", "demo-analyst", now=NOW)
        self.assertEqual(resumed.status.value, "triaged")

    def test_reopen_clears_closure(self):
        incident = self.create()
        for status in ("triaged", "investigating", "contained",
                       "eradicated", "recovered", "closed"):
            self.service.transition(incident.id, status, "demo-analyst", now=NOW)
        reopened = self.service.transition(incident.id, "investigating",
                                           "demo-analyst", now=NOW)
        self.assertIsNone(reopened.closed_at)
        self.assertIsNone(reopened.resolved_at)

    def test_missing_incident(self):
        with self.assertRaises(NotFoundError):
            self.service.get_incident("INC-2026-9999")

    def test_timeline_records_events(self):
        incident = self.create()
        self.service.add_note(incident.id, "demo-analyst", "Checked mail gateway logs.", now=NOW)
        kinds = [e.kind for e in self.service.timeline(incident.id)]
        self.assertIn("created", kinds)
        self.assertIn("assigned", kinds)
        self.assertIn("note", kinds)

    def test_assign_and_unassign(self):
        incident = self.create(assignee=None)
        assigned = self.service.assign(incident.id, "second-analyst", "demo-lead", now=NOW)
        self.assertEqual(assigned.assignee, "second-analyst")
        cleared = self.service.assign(incident.id, None, "demo-lead", now=NOW)
        self.assertIsNone(cleared.assignee)

    def test_severity_change_recomputes_sla(self):
        incident = self.create(severity="low")
        updated = self.service.change_severity(incident.id, "critical",
                                               "demo-lead", now=NOW)
        self.assertEqual(updated.due_ack_at, NOW + timedelta(minutes=15))

    def test_list_filters_and_triage_order(self):
        self.create(severity="low", title="Low severity demo incident")
        self.create(severity="critical", title="Critical demo incident here")
        self.create(category="malware", title="Malware demo incident here")
        phishing = self.service.list_incidents(category="phishing")
        self.assertEqual(len(phishing), 2)
        triage = self.service.list_incidents(triage_order=True)
        self.assertEqual(triage[0].severity.value, "critical")
        searched = self.service.list_incidents(query="Malware demo")
        self.assertEqual(len(searched), 1)


class TestIOCs(ServiceTestCase):
    def test_add_and_list_ioc(self):
        incident = self.create()
        ioc = self.service.add_ioc(incident.id, {"type": "ipv4", "value": "192.0.2.10"},
                                   actor="demo-analyst", now=NOW)
        self.assertEqual(ioc.value, "192.0.2.10")
        self.assertEqual(len(self.service.list_iocs(incident.id)), 1)

    def test_duplicate_ioc_conflicts(self):
        incident = self.create()
        self.service.add_ioc(incident.id, {"type": "domain", "value": "bad.example.net"},
                             actor="demo-analyst", now=NOW)
        with self.assertRaises(ConflictError):
            self.service.add_ioc(incident.id,
                                 {"type": "domain", "value": "BAD.example.net"},
                                 actor="demo-analyst", now=NOW)

    def test_correlation_across_incidents(self):
        first, second = self.create(), self.create(title="Second related demo incident")
        for incident in (first, second):
            self.service.add_ioc(incident.id, {"type": "ipv4", "value": "198.51.100.7"},
                                 actor="demo-analyst", now=NOW)
        self.assertEqual(self.service.correlate_ioc("198.51.100.7"),
                         [first.id, second.id])


class TestStats(ServiceTestCase):
    def test_dashboard_stats(self):
        first = self.create(severity="high")
        self.create(severity="low", assignee=None,
                    title="Unassigned low demo incident")
        self.service.transition(first.id, "triaged", "demo-analyst",
                                now=NOW + timedelta(minutes=30))
        stats = self.service.dashboard_stats(now=NOW + timedelta(hours=1))
        self.assertEqual(stats["total_incidents"], 2)
        self.assertEqual(stats["open_incidents"], 2)
        self.assertEqual(stats["unassigned_open"], 1)
        self.assertEqual(stats["open_by_severity"]["high"], 1)
        self.assertEqual(stats["mean_time_to_acknowledge_minutes"], 30.0)
        self.assertEqual(stats["sla_breached"], 0)

    def test_empty_stats(self):
        stats = self.service.dashboard_stats(now=NOW)
        self.assertEqual(stats["total_incidents"], 0)
        self.assertIsNone(stats["mean_time_to_resolve_minutes"])


if __name__ == "__main__":
    unittest.main()
