# Architecture notes

![Architecture](../assets/architecture.svg)

## Layers

- **Models** (`models.py`) — dataclasses, enums, lifecycle map, payload validation.
- **Domain rules** (`ioc.py`, `sla.py`, `playbooks.py`) — pure functions and data, easy to unit test.
- **Repository** (`db.py`) — SQLite with parameterised SQL; the only module that speaks SQL.
- **Service** (`services.py`) — all business rules; time is injectable (`now=`) for deterministic SLA tests.
- **Interfaces** (`api.py`, `cli.py`, `reports.py`) — thin adapters over the service.

The layout deliberately mirrors a FastAPI project (routers → services →
repositories → models). Porting to FastAPI + PostgreSQL would mean
replacing `api.py` with routers and `db.py` with an ORM repository; the
service and domain layers would carry over unchanged.

## Design decisions

- **Standard library only** — zero install friction for reviewers; the
  trade-off is a hand-rolled WSGI router instead of framework features.
- **SQLite** — right-sized for a single-team tool and demos; WAL mode,
  foreign keys on, one repository object per process.
- **Timeline as audit trail** — every mutation writes a timeline event
  with actor and timestamp.
- **Defanged reporting** — HTML reports defang IOCs so they cannot be
  clicked through by accident; all text is HTML-escaped.
- **Synthetic data only** — RFC 5737 addresses and `example.*` domains.
