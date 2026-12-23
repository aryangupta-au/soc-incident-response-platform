"""Command-line interface: `python -m soc_ir <command>`.

Examples:
    python -m soc_ir --db demo.db seed
    python -m soc_ir --db demo.db list --order triage
    python -m soc_ir --db demo.db show INC-2026-0001
    python -m soc_ir --db demo.db report INC-2026-0001 --format html --out report.html
    python -m soc_ir serve --port 8765
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from wsgiref.simple_server import make_server

from . import playbooks as playbook_module
from .api import create_app
from .config import Config
from .db import Repository
from .errors import SocError
from .reports import html_report, json_report_text
from .seed import seed
from .services import IncidentService


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-ir",
        description="SOC incident response platform (defensive, local-first).")
    parser.add_argument("--db", help="SQLite database path (default from config/env)")
    parser.add_argument("--config", help="JSON config file path")
    parser.add_argument("--actor", default="soc-analyst",
                        help="name recorded on timeline events")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="create the database schema")
    sub.add_parser("seed", help="load fictional synthetic demo incidents")

    create = sub.add_parser("create", help="create an incident")
    create.add_argument("--title", required=True)
    create.add_argument("--description", required=True)
    create.add_argument("--severity", default="medium",
                        choices=["critical", "high", "medium", "low"])
    create.add_argument("--category", default="other")
    create.add_argument("--source", default="manual")
    create.add_argument("--reporter", default="soc-analyst")
    create.add_argument("--assignee")
    create.add_argument("--asset", action="append", default=[])
    create.add_argument("--tag", action="append", default=[])

    listing = sub.add_parser("list", help="list incidents")
    listing.add_argument("--status")
    listing.add_argument("--severity")
    listing.add_argument("--category")
    listing.add_argument("--assignee")
    listing.add_argument("--query")
    listing.add_argument("--order", choices=["newest", "triage"], default="newest")
    listing.add_argument("--limit", type=int, default=50)

    show = sub.add_parser("show", help="show incident detail as JSON")
    show.add_argument("incident_id")

    transition = sub.add_parser("transition", help="change incident status")
    transition.add_argument("incident_id")
    transition.add_argument("status")
    transition.add_argument("--note", default="")

    assign = sub.add_parser("assign", help="assign (or --clear) an incident")
    assign.add_argument("incident_id")
    assign.add_argument("assignee", nargs="?")
    assign.add_argument("--clear", action="store_true")

    severity = sub.add_parser("severity", help="re-triage severity")
    severity.add_argument("incident_id")
    severity.add_argument("severity")

    note = sub.add_parser("note", help="add a timeline note")
    note.add_argument("incident_id")
    note.add_argument("message")

    ioc = sub.add_parser("add-ioc", help="record an indicator of compromise")
    ioc.add_argument("incident_id")
    ioc.add_argument("type", choices=["ipv4", "domain", "url", "email",
                                      "md5", "sha1", "sha256", "filename"])
    ioc.add_argument("value")
    ioc.add_argument("--verdict", default="unknown")
    ioc.add_argument("--confidence", default="medium")
    ioc.add_argument("--notes", default="")

    sub.add_parser("playbooks", help="list response playbooks")

    start = sub.add_parser("start-playbook", help="start a playbook checklist")
    start.add_argument("incident_id")
    start.add_argument("playbook_id", nargs="?",
                       help="defaults to the playbook for the incident category")

    step = sub.add_parser("complete-step", help="complete a checklist step")
    step.add_argument("run_id", type=int)
    step.add_argument("step_id")
    step.add_argument("--note", default="")

    sub.add_parser("stats", help="dashboard statistics as JSON")
    sub.add_parser("escalations", help="open incidents needing escalation")

    sla = sub.add_parser("sla", help="SLA status for one incident")
    sla.add_argument("incident_id")

    report = sub.add_parser("report", help="write an incident report")
    report.add_argument("incident_id")
    report.add_argument("--format", choices=["json", "html"], default="json")
    report.add_argument("--out", help="output file (default: stdout)")

    serve = sub.add_parser("serve", help="run the REST API (local development)")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    return parser


def _print_json(payload) -> None:
    print(json.dumps(payload, indent=2))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = Config.load(args.config)
        if args.db:
            config.db_path = args.db
        service = IncidentService(Repository(config.db_path),
                                  sla_table=config.sla_minutes)
        actor = args.actor

        if args.command == "init-db":
            print(f"Database ready at {config.db_path}")
        elif args.command == "seed":
            ids = seed(service)
            print("Seeded fictional synthetic incidents: " + ", ".join(ids))
        elif args.command == "create":
            incident = service.create_incident({
                "title": args.title, "description": args.description,
                "severity": args.severity, "category": args.category,
                "source": args.source, "reporter": args.reporter,
                "assignee": args.assignee, "affected_assets": args.asset,
                "tags": args.tag})
            _print_json(incident.to_dict())
        elif args.command == "list":
            filters = {k: getattr(args, k) for k in
                       ("status", "severity", "category", "assignee", "query")
                       if getattr(args, k)}
            incidents = service.list_incidents(
                triage_order=args.order == "triage", limit=args.limit, **filters)
            for incident in incidents:
                print(f"{incident.id}  {incident.severity.priority_label} "
                      f"{incident.severity.value:<8} {incident.status.value:<13} "
                      f"{incident.assignee or 'unassigned':<16} {incident.title}")
            print(f"{len(incidents)} incident(s)")
        elif args.command == "show":
            _print_json(service.incident_detail(args.incident_id))
        elif args.command == "transition":
            incident = service.transition(args.incident_id, args.status, actor,
                                          note=args.note)
            print(f"{incident.id} is now {incident.status.value}")
        elif args.command == "assign":
            if args.clear:
                incident = service.assign(args.incident_id, None, actor)
            elif args.assignee:
                incident = service.assign(args.incident_id, args.assignee, actor)
            else:
                print("error: provide an assignee or --clear", file=sys.stderr)
                return 2
            print(f"{incident.id} assignee: {incident.assignee or 'unassigned'}")
        elif args.command == "severity":
            incident = service.change_severity(args.incident_id, args.severity, actor)
            print(f"{incident.id} severity: {incident.severity.value}")
        elif args.command == "note":
            event = service.add_note(args.incident_id, actor, args.message)
            print(f"Note added to {args.incident_id} (event {event.id})")
        elif args.command == "add-ioc":
            ioc = service.add_ioc(args.incident_id, {
                "type": args.type, "value": args.value, "verdict": args.verdict,
                "confidence": args.confidence, "notes": args.notes}, actor=actor)
            _print_json(ioc.to_dict())
        elif args.command == "playbooks":
            for playbook in playbook_module.list_playbooks():
                print(f"{playbook['id']:<24} {playbook['name']} "
                      f"({playbook['step_count']} steps)")
        elif args.command == "start-playbook":
            run = service.start_playbook(args.incident_id, args.playbook_id,
                                         actor=actor)
            _print_json(run.to_dict())
        elif args.command == "complete-step":
            run = service.complete_playbook_step(args.run_id, args.step_id, actor,
                                                 note=args.note)
            print(f"Run {run.id}: {run.status}, {run.progress_percent}% complete")
        elif args.command == "stats":
            _print_json(service.dashboard_stats())
        elif args.command == "escalations":
            rows = service.escalations()
            for row in rows:
                print(f"L{row['escalation_level']} {row['incident_id']} "
                      f"{row['severity']} {row['overall']}: {row['action']}")
            print(f"{len(rows)} escalation(s)")
        elif args.command == "sla":
            _print_json(service.sla_for(args.incident_id))
        elif args.command == "report":
            detail = service.incident_detail(args.incident_id)
            text = (html_report(detail, config.organisation)
                    if args.format == "html"
                    else json_report_text(detail, config.organisation))
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
                print(f"Report written to {args.out}")
            else:
                print(text, end="")
        elif args.command == "serve":
            host = args.host or config.host
            port = args.port or config.port
            app = create_app(service=service, config=config)
            print(f"SOC IR API on http://{host}:{port} (Ctrl+C to stop). "
                  "No authentication — local use only.")
            with make_server(host, port, app) as server:
                server.serve_forever()
        return 0
    except SocError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
