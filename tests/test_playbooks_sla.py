import unittest
from datetime import datetime, timedelta, timezone

from soc_ir import playbooks
from soc_ir.db import Repository
from soc_ir.errors import ConflictError, NotFoundError, ValidationError
from soc_ir.services import IncidentService
from soc_ir.sla import DEFAULT_SLA_MINUTES, sla_deadlines
from soc_ir.models import Severity

NOW = datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc)


def make_service():
    return IncidentService(Repository(":memory:"))


def create(service, category="phishing", severity="medium", assignee="demo-analyst"):
    return service.create_incident({
        "title": f"Demo {category} incident for tests",
        "description": "Synthetic incident used by the test suite.",
        "severity": severity, "category": category, "source": "manual",
        "reporter": "demo-analyst", "assignee": assignee}, now=NOW)


class TestPlaybookData(unittest.TestCase):
    def test_all_four_playbooks_present(self):
        self.assertEqual(set(playbooks.PLAYBOOKS),
                         {"phishing", "brute-force", "malware", "ransomware-readiness"})

    def test_playbook_structure_is_valid(self):
        self.assertEqual(playbooks.validate_playbooks(), [])

    def test_category_mapping(self):
        self.assertEqual(playbooks.playbook_for_category("brute_force")["id"],
                         "brute-force")
        self.assertIsNone(playbooks.playbook_for_category("other"))

    def test_unknown_playbook(self):
        with self.assertRaises(NotFoundError):
            playbooks.get_playbook("nope")

    def test_list_playbooks_hides_steps(self):
        listed = playbooks.list_playbooks()
        self.assertTrue(all("steps" not in p and p["step_count"] >= 6 for p in listed))


class TestChecklistEngine(unittest.TestCase):
    def setUp(self):
        self.service = make_service()
        self.incident = create(self.service)

    def test_start_default_playbook_for_category(self):
        run = self.service.start_playbook(self.incident.id, actor="demo-analyst", now=NOW)
        self.assertEqual(run.playbook_id, "phishing")
        self.assertEqual(run.progress_percent, 0)
        self.assertEqual(run.status, "in_progress")

    def test_duplicate_active_run_conflicts(self):
        self.service.start_playbook(self.incident.id, actor="demo-analyst", now=NOW)
        with self.assertRaises(ConflictError):
            self.service.start_playbook(self.incident.id, actor="demo-analyst", now=NOW)

    def test_complete_step_updates_progress(self):
        run = self.service.start_playbook(self.incident.id, actor="demo-analyst", now=NOW)
        updated = self.service.complete_playbook_step(
            run.id, run.steps[0]["step_id"], "demo-analyst", now=NOW)
        self.assertGreater(updated.progress_percent, 0)
        self.assertEqual(updated.steps[0]["done_by"], "demo-analyst")

    def test_complete_step_twice_rejected(self):
        run = self.service.start_playbook(self.incident.id, actor="demo-analyst", now=NOW)
        step_id = run.steps[0]["step_id"]
        self.service.complete_playbook_step(run.id, step_id, "demo-analyst", now=NOW)
        with self.assertRaises(ValidationError):
            self.service.complete_playbook_step(run.id, step_id, "demo-analyst", now=NOW)

    def test_unknown_step_rejected(self):
        run = self.service.start_playbook(self.incident.id, actor="demo-analyst", now=NOW)
        with self.assertRaises(NotFoundError):
            self.service.complete_playbook_step(run.id, "xx-99", "demo-analyst", now=NOW)

    def test_run_completes_when_required_steps_done(self):
        run = self.service.start_playbook(self.incident.id, "brute-force",
                                          actor="demo-analyst", now=NOW)
        for step in list(run.steps):
            if step["required"]:
                run = self.service.complete_playbook_step(
                    run.id, step["step_id"], "demo-analyst", now=NOW)
        self.assertEqual(run.status, "completed")
        self.assertIsNotNone(run.completed_at)

    def test_no_default_playbook_for_other_category(self):
        other = create(self.service, category="other")
        with self.assertRaises(ValidationError):
            self.service.start_playbook(other.id, actor="demo-analyst", now=NOW)


class TestSLA(unittest.TestCase):
    def setUp(self):
        self.service = make_service()

    def test_default_targets(self):
        ack, resolve = sla_deadlines(Severity.CRITICAL, NOW)
        self.assertEqual(ack, NOW + timedelta(minutes=15))
        self.assertEqual(resolve, NOW + timedelta(hours=4))
        self.assertEqual(DEFAULT_SLA_MINUTES[Severity.LOW], (1440, 4320))

    def test_on_track(self):
        incident = create(self.service, severity="high")
        result = self.service.sla_for(incident.id, now=NOW + timedelta(minutes=10))
        self.assertEqual(result["overall"], "on_track")
        self.assertEqual(result["escalation_level"], 0)

    def test_at_risk(self):
        incident = create(self.service, severity="high")  # ack due in 60m
        result = self.service.sla_for(incident.id, now=NOW + timedelta(minutes=50))
        self.assertEqual(result["acknowledge"], "at_risk")
        self.assertEqual(result["escalation_level"], 1)

    def test_breached_critical_escalates_to_manager(self):
        incident = create(self.service, severity="critical")
        result = self.service.sla_for(incident.id, now=NOW + timedelta(hours=2))
        self.assertEqual(result["overall"], "breached")
        self.assertEqual(result["escalation_level"], 3)
        self.assertIn("incident manager", result["escalation_action"])

    def test_acknowledged_in_time_is_met(self):
        incident = create(self.service, severity="high")
        self.service.transition(incident.id, "triaged", "demo-analyst",
                                now=NOW + timedelta(minutes=30))
        result = self.service.sla_for(incident.id, now=NOW + timedelta(minutes=45))
        self.assertEqual(result["acknowledge"], "met")

    def test_unassigned_p1_nudged_even_inside_sla(self):
        incident = create(self.service, severity="critical", assignee=None)
        result = self.service.sla_for(incident.id, now=NOW + timedelta(minutes=1))
        self.assertEqual(result["escalation_level"], 1)

    def test_escalations_list_sorted(self):
        create(self.service, severity="critical")
        create(self.service, severity="low")
        rows = self.service.escalations(now=NOW + timedelta(days=1))
        self.assertTrue(rows)
        self.assertEqual(rows[0]["escalation_level"], 3)


if __name__ == "__main__":
    unittest.main()
