# SOC Incident Response Platform

![SOC Incident Response Platform](assets/banner.svg)

A defensive, local-first incident management platform for a small security
operations centre (SOC), built by **Aryan Gupta**
([github.com/aryangupta-au](https://github.com/aryangupta-au)) — Master of
Networking in Cybersecurity graduate targeting entry-level SOC / security
analyst roles in Australia.

It covers the day-to-day workflow of a SOC analyst: triage an alert into an
incident, track it through a NIST SP 800-61 style lifecycle, record
indicators of compromise (IOCs), work a structured response playbook
checklist, watch SLA deadlines and escalations, and produce a shareable
incident report.

> **Data notice:** every demo/sample record in this repository is fictional
> and synthetic. IP addresses come from the RFC 5737 documentation ranges
> (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and domains use
> `example.*`. Nothing here contacts, scans or attacks any system — the
> tooling is defensive only.

![Dashboard mockup (synthetic data)](assets/dashboard-mockup.svg)

## Features

- **Incident management** — create, triage, assign and re-prioritise
  incidents (`INC-2026-0001` style ids), with severity P1–P4
  (critical/high/medium/low), category, source (SIEM, EDR, email gateway,
  user report…), affected assets and tags.
- **Lifecycle state machine** — `new → triaged → investigating → contained →
  eradicated → recovered → closed`, plus `on_hold` and reopening. Invalid
  transitions are rejected with a clear error; acknowledgement, resolution
  and closure timestamps are captured automatically.
- **Timeline / audit trail** — every creation, assignment, status change,
  note, IOC and playbook step is recorded with actor and timestamp.
- **IOC store** — IPv4, domain, URL, email, MD5/SHA1/SHA256 and filename
  indicators with validation, normalisation, defang/refang handling,
  verdict + confidence, duplicate detection and cross-incident correlation
  ("which other incidents mention this indicator?").
- **Response playbooks** — four structured checklists (phishing,
  brute-force/credential stuffing, malware, ransomware readiness) organised
  by NIST phases, with per-step guidance, required/optional steps, progress
  tracking and automatic completion.
- **SLA & escalation engine** — acknowledge/resolve targets per severity
  (configurable), `on_track` / `at_risk` / `breached` evaluation, and
  escalation levels 0–3 with a recommended action (including a nudge for
  unassigned P1/P2 incidents).
- **Dashboard statistics** — open/closed counts, severity and category
  breakdowns, unassigned queue, SLA breaches, mean time to acknowledge and
  mean time to resolve.
- **Reports** — JSON for tooling and a printable HTML report with
  **defanged IOCs** and escaped text, safe to share.
- **REST API + CLI** — the same service layer drives both, so behaviour is
  identical whichever interface an analyst uses.
- **Zero dependencies** — Python 3.10+ standard library only (SQLite
  persistence, WSGI API). The layering mirrors a FastAPI service
  (routers → services → repositories → models) so it can be ported
  directly; see [docs/architecture.md](docs/architecture.md).

![Architecture](assets/architecture.svg)

## Tech stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ (standard library only) |
| API | WSGI REST API (`soc_ir/api.py`), FastAPI-style layering |
| Persistence | SQLite (WAL, parameterised SQL, foreign keys) |
| CLI | `argparse` (`python -m soc_ir …`) |
| Reports | JSON + self-contained HTML |
| Packaging | `pyproject.toml`, Dockerfile, docker-compose |
| CI | GitHub Actions (`.github/workflows/ci.yml`) — Python 3.10/3.11/3.12 |
| Tests | `unittest`, 79 tests |

## Quick start

No installation or dependencies required:

```bash
git clone https://github.com/aryangupta-au/soc-incident-response-platform.git
cd soc-incident-response-platform

# Load fictional synthetic demo incidents and explore
python3 -m soc_ir --db demo.db seed
python3 -m soc_ir --db demo.db list --order triage
python3 -m soc_ir --db demo.db stats
python3 -m soc_ir --db demo.db escalations

# Incident detail, SLA and a shareable HTML report
python3 -m soc_ir --db demo.db show INC-2026-0001
python3 -m soc_ir --db demo.db sla INC-2026-0001
python3 -m soc_ir --db demo.db report INC-2026-0001 --format html --out report.html

# Run the REST API locally
python3 -m soc_ir --db demo.db serve --port 8765
curl -s localhost:8765/health
curl -s localhost:8765/api/v1/stats
```

> Incident ids include the creation year, so ids from the seed command
> depend on when you run it.

### Docker

```bash
docker compose up --build
curl -s localhost:8765/health
```

Compose binds to `127.0.0.1` only, because the API has no authentication
(see *Honest limits*).

### Configuration

Copy `config.example.json`, adjust, and pass `--config`, or use
environment variables (which take precedence): `SOC_IR_DB`, `SOC_IR_HOST`,
`SOC_IR_PORT`, `SOC_IR_ORG`, `SOC_IR_CONFIG`. SLA targets are
`[acknowledge_minutes, resolve_minutes]` per severity. The config holds no
secrets — this application needs none.

Default SLA targets: critical 15m/4h, high 1h/8h, medium 4h/24h,
low 24h/72h.

## CLI reference

```text
python -m soc_ir [--db PATH] [--config PATH] [--actor NAME] <command>

init-db | seed | playbooks | stats | escalations
create --title … --description … [--severity] [--category] [--source]
       [--reporter] [--assignee] [--asset …] [--tag …]
list [--status] [--severity] [--category] [--assignee] [--query]
     [--order newest|triage] [--limit N]
show <id>            transition <id> <status> [--note …]
assign <id> <name>|--clear        severity <id> <severity>
note <id> "message"
add-ioc <id> <type> <value> [--verdict] [--confidence] [--notes]
start-playbook <id> [playbook_id]     complete-step <run_id> <step_id>
sla <id>             report <id> [--format json|html] [--out FILE]
serve [--host] [--port]
```

## REST API

Full reference: [docs/api.md](docs/api.md). Highlights:

```bash
# Create an incident
curl -s -X POST localhost:8765/api/v1/incidents \
  -H 'Content-Type: application/json' \
  -d '{"title":"[Synthetic] Suspicious sign-in","description":"Fictional demo incident.","severity":"high","category":"suspicious_login","source":"siem","reporter":"demo-analyst"}'

# Triage it, add an IOC, start the category playbook
curl -s -X POST localhost:8765/api/v1/incidents/INC-2026-0005/transition \
  -d '{"status":"triaged","actor":"demo-analyst"}'
curl -s -X POST localhost:8765/api/v1/incidents/INC-2026-0005/iocs \
  -d '{"type":"ipv4","value":"192.0.2.45","verdict":"suspicious","confidence":"high"}'
curl -s localhost:8765/api/v1/incidents/INC-2026-0005/report?format=html
```

## Playbooks

| Playbook | Covers |
|---|---|
| `phishing` | Preserve evidence, find recipients, purge mail, block URLs, reset exposed credentials, check mailbox rules |
| `brute-force` | Confirm pattern, check for successful sign-ins, block sources, enforce MFA, reset targeted passwords |
| `malware` | Record EDR detail, fleet-wide scope hunt, isolate host, block C2, rebuild, reset credentials |
| `ransomware-readiness` | Confirm encryption, declare major incident, isolate, protect backups, restore from clean backups, report/review |

Detail: [docs/playbooks.md](docs/playbooks.md).

## Project structure

```text
soc_ir/
  models.py     dataclasses, enums, lifecycle map, payload validation
  ioc.py        IOC validation/normalisation, defang/refang
  sla.py        SLA targets, at-risk/breach logic, escalation levels
  playbooks.py  playbook data + checklist engine
  db.py         SQLite repository (the only SQL in the project)
  services.py   business rules: lifecycle, IOCs, playbooks, stats
  api.py        WSGI REST API (FastAPI-style routes)
  cli.py        command-line interface
  reports.py    JSON + HTML incident reports (defanged IOCs)
  seed.py       fictional synthetic demo data
  config.py     JSON config + environment overrides
tests/          79 unittest tests (models/IOC, services, playbooks/SLA, API/CLI/reports)
assets/         original SVG banner, architecture diagram, dashboard mockup
docs/           API reference, playbooks, architecture notes
samples/        synthetic example payloads
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

79 tests cover payload/IOC validation, the lifecycle state machine,
timeline recording, IOC de-duplication and correlation, the checklist
engine, SLA at-risk/breach/escalation maths (with injected time, so they
are deterministic), the REST API end-to-end via WSGI, the CLI against a
temporary database, report escaping/defanging, config parsing and seeding.

## What I learned

- Modelling the incident lifecycle as an explicit transition map (instead
  of free-form status strings) makes invalid workflows impossible and the
  rules easy to test.
- Injecting `now` through the service layer turns SLA/escalation logic —
  normally painful to test — into simple deterministic unit tests.
- A strict layering (interfaces → services → repository) meant the CLI,
  API and reports share every business rule; adding an interface costs
  almost nothing.
- Defensive details matter in reporting: defanging IOCs and escaping HTML
  prevents a shared report from becoming a click-through risk.
- Standard-library-only is a real constraint that forces clear design, but
  a framework (FastAPI) and PostgreSQL are the right next step for
  multi-user production use — the layering here is shaped for that port.

## Honest limits

- **No authentication or authorisation.** The API/CLI trust the `actor`
  name supplied. Run locally or behind your own authenticated reverse
  proxy; never expose it directly to a network.
- **Single-node SQLite.** Fine for one team/demo; not a multi-writer
  production database.
- **No SIEM/EDR integrations or notifications.** Incidents are created via
  API/CLI; escalation output is advisory (no email/Slack paging).
- **Playbooks are guidance, not automation.** Steps are completed manually
  by an analyst; nothing is executed against real systems.
- SLA targets and escalation actions are illustrative defaults — tune them
  to your organisation's policy.
- This is a portfolio project demonstrating SOC workflow engineering; it
  is not a replacement for a commercial SOAR/SIRP platform.

## Roadmap ideas

- FastAPI + PostgreSQL port with JWT auth and role-based access
- Web dashboard consuming the existing REST API
- Webhook ingestion from SIEM/EDR alert formats
- Notification hooks (email/Slack) for escalation levels 2–3
- MITRE ATT&CK technique tagging on incidents and IOCs

## Licence

MIT — see [LICENSE](LICENSE).
