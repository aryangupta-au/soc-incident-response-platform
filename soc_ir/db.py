"""SQLite persistence (repository layer).

One connection per repository instance; WAL mode for file databases.
All SQL is parameterised. Lists (assets/tags/steps) are stored as JSON
text, which keeps the schema small while remaining queryable enough
for a single-team SOC tool.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .models import IOC, Incident, PlaybookRun, Severity, Status, TimelineEvent, iso, parse_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL,
    reporter TEXT NOT NULL,
    assignee TEXT,
    affected_assets TEXT NOT NULL DEFAULT '[]',
    tags TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    acknowledged_at TEXT,
    resolved_at TEXT,
    closed_at TEXT,
    due_ack_at TEXT,
    due_resolve_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    verdict TEXT NOT NULL DEFAULT 'unknown',
    confidence TEXT NOT NULL DEFAULT 'medium',
    notes TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL,
    UNIQUE(incident_id, type, value)
);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);

CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_incident ON timeline(incident_id, at);

CREATE TABLE IF NOT EXISTS playbook_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    playbook_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'in_progress',
    steps TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_incident ON playbook_runs(incident_id);

CREATE TABLE IF NOT EXISTS counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""


class Repository:
    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- incidents -------------------------------------------------------
    def next_incident_id(self, year: int) -> str:
        key = f"incident-{year}"
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM counters WHERE name = ?", (key,)).fetchone()
            value = (row["value"] + 1) if row else 1
            self._conn.execute(
                "INSERT INTO counters(name, value) VALUES(?, ?) "
                "ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                (key, value))
            self._conn.commit()
        return f"INC-{year}-{value:04d}"

    def insert_incident(self, incident: Incident) -> Incident:
        with self._lock:
            self._conn.execute(
                """INSERT INTO incidents(id, title, description, severity, status,
                   category, source, reporter, assignee, affected_assets, tags,
                   created_at, updated_at, acknowledged_at, resolved_at, closed_at,
                   due_ack_at, due_resolve_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (incident.id, incident.title, incident.description,
                 incident.severity.value, incident.status.value, incident.category,
                 incident.source, incident.reporter, incident.assignee,
                 json.dumps(incident.affected_assets), json.dumps(incident.tags),
                 iso(incident.created_at), iso(incident.updated_at),
                 iso(incident.acknowledged_at), iso(incident.resolved_at),
                 iso(incident.closed_at), iso(incident.due_ack_at),
                 iso(incident.due_resolve_at)))
            self._conn.commit()
        return incident

    def update_incident(self, incident: Incident) -> Incident:
        with self._lock:
            self._conn.execute(
                """UPDATE incidents SET title=?, description=?, severity=?, status=?,
                   category=?, source=?, reporter=?, assignee=?, affected_assets=?,
                   tags=?, updated_at=?, acknowledged_at=?, resolved_at=?,
                   closed_at=?, due_ack_at=?, due_resolve_at=? WHERE id=?""",
                (incident.title, incident.description, incident.severity.value,
                 incident.status.value, incident.category, incident.source,
                 incident.reporter, incident.assignee,
                 json.dumps(incident.affected_assets), json.dumps(incident.tags),
                 iso(incident.updated_at), iso(incident.acknowledged_at),
                 iso(incident.resolved_at), iso(incident.closed_at),
                 iso(incident.due_ack_at), iso(incident.due_resolve_at),
                 incident.id))
            self._conn.commit()
        return incident

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_incident(row) if row else None

    def list_incidents(self, *, status=None, severity=None, category=None,
                       assignee=None, query=None, limit=100, offset=0) -> list[Incident]:
        clauses, params = [], []
        if status:
            clauses.append("status = ?"); params.append(status)
        if severity:
            clauses.append("severity = ?"); params.append(severity)
        if category:
            clauses.append("category = ?"); params.append(category)
        if assignee:
            clauses.append("assignee = ?"); params.append(assignee)
        if query:
            clauses.append("(title LIKE ? OR description LIKE ? OR id LIKE ?)")
            like = f"%{query}%"
            params += [like, like, like]
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM incidents {where} "
                "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                (*params, limit, offset)).fetchall()
        incidents = [self._row_to_incident(r) for r in rows]
        # Severity-first triage order within the page is a service concern;
        # the repository returns newest-first, documented in the API docs.
        return incidents

    def count_incidents(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) AS c FROM incidents").fetchone()["c"]

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> Incident:
        return Incident(
            id=row["id"], title=row["title"], description=row["description"],
            severity=Severity(row["severity"]), status=Status(row["status"]),
            category=row["category"], source=row["source"], reporter=row["reporter"],
            assignee=row["assignee"],
            affected_assets=json.loads(row["affected_assets"]),
            tags=json.loads(row["tags"]),
            created_at=parse_iso(row["created_at"]),
            updated_at=parse_iso(row["updated_at"]),
            acknowledged_at=parse_iso(row["acknowledged_at"]),
            resolved_at=parse_iso(row["resolved_at"]),
            closed_at=parse_iso(row["closed_at"]),
            due_ack_at=parse_iso(row["due_ack_at"]),
            due_resolve_at=parse_iso(row["due_resolve_at"]),
        )

    # -- IOCs ------------------------------------------------------------
    def insert_ioc(self, ioc: IOC) -> IOC:
        with self._lock:
            cursor = self._conn.execute(
                """INSERT INTO iocs(incident_id, type, value, verdict, confidence,
                   notes, first_seen_at) VALUES (?,?,?,?,?,?,?)""",
                (ioc.incident_id, ioc.type, ioc.value, ioc.verdict, ioc.confidence,
                 ioc.notes, iso(ioc.first_seen_at)))
            ioc.id = cursor.lastrowid
            self._conn.commit()
        return ioc

    def list_iocs(self, incident_id: str) -> list[IOC]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM iocs WHERE incident_id = ? ORDER BY id",
                (incident_id,)).fetchall()
        return [IOC(id=r["id"], incident_id=r["incident_id"], type=r["type"],
                    value=r["value"], verdict=r["verdict"],
                    confidence=r["confidence"], notes=r["notes"],
                    first_seen_at=parse_iso(r["first_seen_at"])) for r in rows]

    def find_ioc(self, incident_id: str, ioc_type: str, value: str) -> IOC | None:
        for ioc in self.list_iocs(incident_id):
            if ioc.type == ioc_type and ioc.value == value:
                return ioc
        return None

    def incidents_sharing_ioc(self, value: str) -> list[str]:
        """Correlation helper: which incidents mention this indicator?"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT incident_id FROM iocs WHERE value = ? ORDER BY incident_id",
                (value,)).fetchall()
        return [r["incident_id"] for r in rows]

    # -- timeline ---------------------------------------------------------
    def insert_event(self, event: TimelineEvent) -> TimelineEvent:
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO timeline(incident_id, at, actor, kind, message) "
                "VALUES (?,?,?,?,?)",
                (event.incident_id, iso(event.at), event.actor, event.kind,
                 event.message))
            event.id = cursor.lastrowid
            self._conn.commit()
        return event

    def list_events(self, incident_id: str) -> list[TimelineEvent]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM timeline WHERE incident_id = ? ORDER BY at, id",
                (incident_id,)).fetchall()
        return [TimelineEvent(id=r["id"], incident_id=r["incident_id"],
                              at=parse_iso(r["at"]), actor=r["actor"],
                              kind=r["kind"], message=r["message"]) for r in rows]

    # -- playbook runs -----------------------------------------------------
    def insert_run(self, run: PlaybookRun) -> PlaybookRun:
        with self._lock:
            cursor = self._conn.execute(
                """INSERT INTO playbook_runs(incident_id, playbook_id, status, steps,
                   started_at, completed_at) VALUES (?,?,?,?,?,?)""",
                (run.incident_id, run.playbook_id, run.status, json.dumps(run.steps),
                 iso(run.started_at), iso(run.completed_at)))
            run.id = cursor.lastrowid
            self._conn.commit()
        return run

    def update_run(self, run: PlaybookRun) -> PlaybookRun:
        with self._lock:
            self._conn.execute(
                "UPDATE playbook_runs SET status=?, steps=?, completed_at=? WHERE id=?",
                (run.status, json.dumps(run.steps), iso(run.completed_at), run.id))
            self._conn.commit()
        return run

    def get_run(self, run_id: int) -> PlaybookRun | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM playbook_runs WHERE id = ?", (run_id,)).fetchone()
        return self._row_to_run(row) if row else None

    def list_runs(self, incident_id: str) -> list[PlaybookRun]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM playbook_runs WHERE incident_id = ? ORDER BY id",
                (incident_id,)).fetchall()
        return [self._row_to_run(r) for r in rows]

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> PlaybookRun:
        return PlaybookRun(
            id=row["id"], incident_id=row["incident_id"],
            playbook_id=row["playbook_id"], status=row["status"],
            steps=json.loads(row["steps"]),
            started_at=parse_iso(row["started_at"]),
            completed_at=parse_iso(row["completed_at"]))
