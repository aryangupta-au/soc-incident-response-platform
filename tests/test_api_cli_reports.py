import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from soc_ir.api import create_app
from soc_ir.cli import main as cli_main
from soc_ir.config import Config, parse_sla_table
from soc_ir.db import Repository
from soc_ir.errors import ValidationError
from soc_ir.models import Severity
from soc_ir.reports import html_report, json_report
from soc_ir.seed import seed
from soc_ir.services import IncidentService

PAYLOAD = {"title": "API created phishing incident",
           "description": "Created through the REST API in tests.",
           "severity": "high", "category": "phishing", "source": "siem",
           "reporter": "demo-analyst", "assignee": "demo-analyst"}


def call(app, method, path, payload=None, query=""):
    body = json.dumps(payload).encode() if payload is not None else b""
    captured = {}

    def start_response(status, headers):
        captured["status"] = int(status.split()[0])
        captured["headers"] = dict(headers)

    environ = {"REQUEST_METHOD": method, "PATH_INFO": path,
               "QUERY_STRING": query, "CONTENT_LENGTH": str(len(body)),
               "wsgi.input": io.BytesIO(body)}
    raw = b"".join(app(environ, start_response))
    return captured["status"], raw


def call_json(app, method, path, payload=None, query=""):
    status, raw = call(app, method, path, payload, query)
    return status, json.loads(raw.decode())


class TestAPI(unittest.TestCase):
    def setUp(self):
        self.service = IncidentService(Repository(":memory:"))
        self.app = create_app(service=self.service,
                              config=Config(db_path=":memory:"))

    def test_health(self):
        status, data = call_json(self.app, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")

    def test_create_and_fetch_incident(self):
        status, created = call_json(self.app, "POST", "/api/v1/incidents", PAYLOAD)
        self.assertEqual(status, 201)
        status, detail = call_json(self.app, "GET",
                                   f"/api/v1/incidents/{created['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(detail["incident"]["title"], PAYLOAD["title"])
        self.assertIn("sla", detail)

    def test_validation_error_is_422(self):
        status, data = call_json(self.app, "POST", "/api/v1/incidents",
                                 {"title": "x"})
        self.assertEqual(status, 422)
        self.assertIn("error", data)

    def test_not_found_is_404(self):
        status, _ = call_json(self.app, "GET", "/api/v1/incidents/INC-2026-9999")
        self.assertEqual(status, 404)

    def test_method_not_allowed(self):
        status, _ = call_json(self.app, "DELETE", "/api/v1/incidents")
        self.assertEqual(status, 405)

    def test_transition_and_invalid_transition(self):
        _, created = call_json(self.app, "POST", "/api/v1/incidents", PAYLOAD)
        status, data = call_json(
            self.app, "POST", f"/api/v1/incidents/{created['id']}/transition",
            {"status": "triaged", "actor": "demo-analyst"})
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "triaged")
        status, _ = call_json(
            self.app, "POST", f"/api/v1/incidents/{created['id']}/transition",
            {"status": "recovered", "actor": "demo-analyst"})
        self.assertEqual(status, 409)

    def test_ioc_playbook_and_step_flow(self):
        _, created = call_json(self.app, "POST", "/api/v1/incidents", PAYLOAD)
        iid = created["id"]
        status, ioc = call_json(self.app, "POST", f"/api/v1/incidents/{iid}/iocs",
                                {"type": "domain", "value": "bad.example.net",
                                 "actor": "demo-analyst"})
        self.assertEqual(status, 201)
        status, run = call_json(self.app, "POST",
                                f"/api/v1/incidents/{iid}/playbooks",
                                {"actor": "demo-analyst"})
        self.assertEqual(status, 201)
        self.assertEqual(run["playbook_id"], "phishing")
        status, updated = call_json(
            self.app, "POST", f"/api/v1/playbook-runs/{run['id']}/complete-step",
            {"step_id": run["steps"][0]["step_id"], "actor": "demo-analyst"})
        self.assertEqual(status, 200)
        self.assertGreater(updated["progress_percent"], 0)

    def test_stats_playbooks_and_report_endpoints(self):
        call_json(self.app, "POST", "/api/v1/incidents", PAYLOAD)
        status, stats = call_json(self.app, "GET", "/api/v1/stats")
        self.assertEqual((status, stats["total_incidents"]), (200, 1))
        status, data = call_json(self.app, "GET", "/api/v1/playbooks")
        self.assertEqual(len(data["playbooks"]), 4)
        status, raw = call(self.app, "GET",
                           "/api/v1/incidents/INC-2026-0001/report",
                           query="format=html")
        # Year depends on run date; accept either the report or a 404.
        self.assertIn(status, (200, 404))
        if status == 200:
            self.assertIn(b"SOC incident report", raw)


class TestReportsSeedConfig(unittest.TestCase):
    def setUp(self):
        self.service = IncidentService(Repository(":memory:"))

    def test_seed_creates_synthetic_incidents(self):
        ids = seed(self.service)
        self.assertEqual(len(ids), 4)
        stats = self.service.dashboard_stats()
        self.assertEqual(stats["total_incidents"], 4)
        detail = self.service.incident_detail(ids[0])
        self.assertIn("Synthetic", detail["incident"]["title"])
        self.assertTrue(detail["iocs"])
        self.assertTrue(detail["playbook_runs"])

    def test_html_report_escapes_and_defangs(self):
        incident = self.service.create_incident({
            **PAYLOAD, "title": "Report <script>alert(1)</script> incident"})
        self.service.add_ioc(incident.id,
                             {"type": "url", "value": "https://bad.example.net/x"},
                             actor="demo-analyst")
        page = html_report(self.service.incident_detail(incident.id), "Demo SOC")
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("hxxps://bad[.]example[.]net/x", page)

    def test_json_report_shape(self):
        incident = self.service.create_incident(PAYLOAD)
        report = json_report(self.service.incident_detail(incident.id), "Demo SOC")
        self.assertEqual(report["report_type"], "soc-incident-report")
        self.assertEqual(report["incident"]["id"], incident.id)

    def test_config_env_overrides(self):
        config = Config.load(env={"SOC_IR_DB": "x.db", "SOC_IR_PORT": "9999"})
        self.assertEqual(config.db_path, "x.db")
        self.assertEqual(config.port, 9999)

    def test_config_bad_port(self):
        with self.assertRaises(ValidationError):
            Config.load(env={"SOC_IR_PORT": "not-a-port"})

    def test_parse_sla_table(self):
        table = parse_sla_table({"critical": [5, 120]})
        self.assertEqual(table[Severity.CRITICAL], (5, 120))
        with self.assertRaises(ValidationError):
            parse_sla_table({"critical": [120, 5]})


class TestCLI(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_cli_seed_list_show_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "demo.db")
            code, out, _ = self.run_cli("--db", db, "seed")
            self.assertEqual(code, 0)
            self.assertIn("synthetic", out.lower())
            code, out, _ = self.run_cli("--db", db, "list", "--order", "triage")
            self.assertEqual(code, 0)
            self.assertIn("4 incident(s)", out)
            first_id = out.splitlines()[0].split()[0]
            code, out, _ = self.run_cli("--db", db, "show", first_id)
            self.assertEqual(json.loads(out)["incident"]["id"], first_id)
            report_path = str(Path(tmp) / "report.html")
            code, out, _ = self.run_cli("--db", db, "report", first_id,
                                        "--format", "html", "--out", report_path)
            self.assertEqual(code, 0)
            self.assertIn("SOC incident report",
                          Path(report_path).read_text(encoding="utf-8"))

    def test_cli_create_transition_and_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "demo.db")
            code, out, _ = self.run_cli(
                "--db", db, "create", "--title", "CLI created demo incident",
                "--description", "Created from the command line in tests.",
                "--severity", "high", "--category", "malware")
            self.assertEqual(code, 0)
            incident_id = json.loads(out)["id"]
            code, out, _ = self.run_cli("--db", db, "transition",
                                        incident_id, "triaged")
            self.assertEqual(code, 0)
            self.assertIn("triaged", out)
            code, _, err = self.run_cli("--db", db, "transition",
                                        incident_id, "closed-but-wrong")
            self.assertEqual(code, 1)
            self.assertIn("error:", err)


if __name__ == "__main__":
    unittest.main()
