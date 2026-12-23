"""REST API as a dependency-free WSGI application.

Route layout mirrors a FastAPI router structure so it can be ported
directly. Run locally with `python -m soc_ir serve` (wsgiref), or mount
`create_app(...)` behind any WSGI server. There is deliberately no
authentication in this portfolio build — see README "Honest limits"
before exposing it anywhere.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs

from . import __version__
from . import playbooks as playbook_module
from .config import Config
from .db import Repository
from .errors import NotFoundError, SocError, ValidationError
from .reports import html_report, json_report
from .services import IncidentService

MAX_BODY_BYTES = 64 * 1024


def _json_response(start_response, status: int, payload) -> list[bytes]:
    body = json.dumps(payload).encode("utf-8")
    start_response(f"{status} {_REASONS.get(status, 'Status')}",
                   [("Content-Type", "application/json"),
                    ("Content-Length", str(len(body)))])
    return [body]


_REASONS = {200: "OK", 201: "Created", 400: "Bad Request", 404: "Not Found",
            405: "Method Not Allowed", 409: "Conflict",
            413: "Payload Too Large", 422: "Unprocessable Entity",
            500: "Internal Server Error"}


def _read_json(environ) -> dict:
    length = int(environ.get("CONTENT_LENGTH") or 0)
    if length > MAX_BODY_BYTES:
        raise ValidationError("request body too large")
    if length == 0:
        return {}
    raw = environ["wsgi.input"].read(length)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError("request body must be valid JSON") from None
    if not isinstance(data, dict):
        raise ValidationError("request body must be a JSON object")
    return data


def create_app(service: IncidentService | None = None,
               config: Config | None = None):
    config = config or Config.load()
    service = service or IncidentService(
        Repository(config.db_path), sla_table=config.sla_minutes)

    def app(environ, start_response):
        method = environ.get("REQUEST_METHOD", "GET").upper()
        path = environ.get("PATH_INFO", "/").rstrip("/") or "/"
        query = {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", "")).items()}
        try:
            return _dispatch(method, path, query, environ, start_response,
                             service, config)
        except SocError as exc:
            return _json_response(start_response, exc.status_code,
                                  {"error": str(exc)})
        except Exception:  # pragma: no cover - defensive guard
            return _json_response(start_response, 500,
                                  {"error": "internal server error"})

    app.service = service  # convenient for tests/embedding
    return app


def _dispatch(method, path, query, environ, start_response, service, config):
    incident_match = re.fullmatch(r"/api/v1/incidents/([^/]+)", path)
    sub_match = re.fullmatch(r"/api/v1/incidents/([^/]+)/([a-z-]+)", path)
    run_match = re.fullmatch(r"/api/v1/playbook-runs/(\d+)/complete-step", path)

    if path in {"/", "/health"}:
        if method != "GET":
            return _method_not_allowed(start_response)
        return _json_response(start_response, 200, {
            "service": "soc-incident-response-platform", "version": __version__,
            "status": "ok", "organisation": config.organisation,
            "docs": "/api/v1/openapi-summary"})

    if path == "/api/v1/openapi-summary":
        return _json_response(start_response, 200, {"routes": ROUTES})

    if path == "/api/v1/stats":
        if method != "GET":
            return _method_not_allowed(start_response)
        return _json_response(start_response, 200, service.dashboard_stats())

    if path == "/api/v1/escalations":
        if method != "GET":
            return _method_not_allowed(start_response)
        return _json_response(start_response, 200,
                              {"escalations": service.escalations()})

    if path == "/api/v1/playbooks":
        if method != "GET":
            return _method_not_allowed(start_response)
        return _json_response(start_response, 200,
                              {"playbooks": playbook_module.list_playbooks()})

    playbook_match = re.fullmatch(r"/api/v1/playbooks/([a-z-]+)", path)
    if playbook_match:
        if method != "GET":
            return _method_not_allowed(start_response)
        return _json_response(
            start_response, 200, playbook_module.get_playbook(playbook_match.group(1)))

    if path == "/api/v1/incidents":
        if method == "GET":
            filters = {k: query[k] for k in
                       ("status", "severity", "category", "assignee", "query")
                       if k in query}
            if "limit" in query:
                filters["limit"] = _int_query(query, "limit")
            if "offset" in query:
                filters["offset"] = _int_query(query, "offset")
            incidents = service.list_incidents(
                triage_order=query.get("order") == "triage", **filters)
            return _json_response(start_response, 200, {
                "incidents": [i.to_dict() for i in incidents],
                "count": len(incidents)})
        if method == "POST":
            incident = service.create_incident(_read_json(environ))
            return _json_response(start_response, 201, incident.to_dict())
        return _method_not_allowed(start_response)

    if incident_match:
        if method != "GET":
            return _method_not_allowed(start_response)
        return _json_response(start_response, 200,
                              service.incident_detail(incident_match.group(1)))

    if sub_match:
        incident_id, action = sub_match.groups()
        if action == "report" and method == "GET":
            detail = service.incident_detail(incident_id)
            if query.get("format") == "html":
                body = html_report(detail, config.organisation).encode("utf-8")
                start_response("200 OK", [("Content-Type", "text/html; charset=utf-8"),
                                          ("Content-Length", str(len(body)))])
                return [body]
            return _json_response(start_response, 200,
                                  json_report(detail, config.organisation))
        if method != "POST":
            return _method_not_allowed(start_response)
        payload = _read_json(environ)
        actor = payload.get("actor", "soc-analyst")
        if action == "transition":
            incident = service.transition(
                incident_id, payload.get("status", ""), actor,
                note=payload.get("note", ""))
            return _json_response(start_response, 200, incident.to_dict())
        if action == "assign":
            incident = service.assign(incident_id, payload.get("assignee"), actor)
            return _json_response(start_response, 200, incident.to_dict())
        if action == "severity":
            incident = service.change_severity(
                incident_id, payload.get("severity", ""), actor)
            return _json_response(start_response, 200, incident.to_dict())
        if action == "notes":
            event = service.add_note(incident_id, actor, payload.get("message", ""))
            return _json_response(start_response, 201, event.to_dict())
        if action == "iocs":
            ioc = service.add_ioc(incident_id, payload, actor=actor)
            return _json_response(start_response, 201, ioc.to_dict())
        if action == "playbooks":
            run = service.start_playbook(
                incident_id, payload.get("playbook_id"), actor=actor)
            return _json_response(start_response, 201, run.to_dict())
        raise NotFoundError(f"unknown incident action: {action}")

    if run_match:
        if method != "POST":
            return _method_not_allowed(start_response)
        payload = _read_json(environ)
        run = service.complete_playbook_step(
            int(run_match.group(1)), payload.get("step_id", ""),
            payload.get("actor", "soc-analyst"), note=payload.get("note", ""))
        return _json_response(start_response, 200, run.to_dict())

    raise NotFoundError(f"route not found: {method} {path}")


def _int_query(query: dict, name: str) -> int:
    try:
        return int(query[name])
    except ValueError:
        raise ValidationError(f"{name} must be an integer") from None


def _method_not_allowed(start_response):
    return _json_response(start_response, 405, {"error": "method not allowed"})


ROUTES = [
    "GET /health",
    "GET /api/v1/stats",
    "GET /api/v1/escalations",
    "GET /api/v1/playbooks",
    "GET /api/v1/playbooks/{playbook_id}",
    "GET /api/v1/incidents?status=&severity=&category=&assignee=&query=&order=triage",
    "POST /api/v1/incidents",
    "GET /api/v1/incidents/{id}",
    "POST /api/v1/incidents/{id}/transition",
    "POST /api/v1/incidents/{id}/assign",
    "POST /api/v1/incidents/{id}/severity",
    "POST /api/v1/incidents/{id}/notes",
    "POST /api/v1/incidents/{id}/iocs",
    "POST /api/v1/incidents/{id}/playbooks",
    "POST /api/v1/playbook-runs/{run_id}/complete-step",
    "GET /api/v1/incidents/{id}/report?format=json|html",
]
