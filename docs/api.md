# REST API reference

Base URL (local): `http://127.0.0.1:8765`. All request/response bodies
are JSON unless noted. Errors return `{"error": "..."}` with
404 (not found), 409 (conflict / invalid transition), 422 (validation)
or 405 (method not allowed). There is no authentication in this
portfolio build — run it locally only (see README, "Honest limits").

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Service status and version |
| GET | `/api/v1/stats` | Dashboard statistics, MTTA/MTTR, escalations |
| GET | `/api/v1/escalations` | Open incidents needing escalation |
| GET | `/api/v1/playbooks` | Playbook catalogue (summary) |
| GET | `/api/v1/playbooks/{id}` | One playbook with all steps |
| GET | `/api/v1/incidents` | List; filters `status`, `severity`, `category`, `assignee`, `query`, `limit`, `offset`, `order=triage` |
| POST | `/api/v1/incidents` | Create an incident (201) |
| GET | `/api/v1/incidents/{id}` | Detail: incident + SLA + IOCs + timeline + playbook runs |
| POST | `/api/v1/incidents/{id}/transition` | `{"status": "triaged", "actor": "...", "note": "..."}` |
| POST | `/api/v1/incidents/{id}/assign` | `{"assignee": "...", "actor": "..."}` (`null` unassigns) |
| POST | `/api/v1/incidents/{id}/severity` | `{"severity": "critical", "actor": "..."}` — SLA recomputed |
| POST | `/api/v1/incidents/{id}/notes` | `{"message": "...", "actor": "..."}` (201) |
| POST | `/api/v1/incidents/{id}/iocs` | `{"type": "ipv4", "value": "192.0.2.45", "verdict": "suspicious", "confidence": "high"}` (201) |
| POST | `/api/v1/incidents/{id}/playbooks` | Start a checklist; omit `playbook_id` to use the category default (201) |
| POST | `/api/v1/playbook-runs/{run_id}/complete-step` | `{"step_id": "ph-1", "actor": "...", "note": "..."}` |
| GET | `/api/v1/incidents/{id}/report?format=json\|html` | Incident report; HTML defangs IOCs |

## Example

```bash
python -m soc_ir --db demo.db seed
python -m soc_ir --db demo.db serve --port 8765 &

curl -s localhost:8765/api/v1/stats
curl -s -X POST localhost:8765/api/v1/incidents \
  -H 'Content-Type: application/json' \
  -d '{"title":"[Synthetic] Suspicious sign-in","description":"Fictional demo incident for the API example.","severity":"high","category":"suspicious_login","source":"siem","reporter":"demo-analyst"}'
```

Incident ids look like `INC-2026-0001`. Severities map to priorities:
critical = P1, high = P2, medium = P3, low = P4. Valid lifecycle:
`new → triaged → investigating → contained → eradicated → recovered → closed`,
with `on_hold` reachable from early states and reopening from `closed`.
