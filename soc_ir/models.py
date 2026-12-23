"""Domain models, enumerations and lifecycle rules.

Pure standard library. The layering mirrors a FastAPI service
(routers -> services -> repositories -> models) so the same code
could be ported to FastAPI/Pydantic without changing the domain.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum

from .errors import ValidationError


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if dt else None


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3}[self.value]

    @property
    def priority_label(self) -> str:
        return {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}[self.value]


class Status(str, Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    ON_HOLD = "on_hold"
    CLOSED = "closed"


# NIST SP 800-61 inspired lifecycle: preparation is out of scope here;
# detection/analysis -> containment -> eradication -> recovery -> lessons.
ALLOWED_TRANSITIONS: dict[Status, set[Status]] = {
    Status.NEW: {Status.TRIAGED, Status.ON_HOLD, Status.CLOSED},
    Status.TRIAGED: {Status.INVESTIGATING, Status.ON_HOLD, Status.CLOSED},
    Status.INVESTIGATING: {Status.CONTAINED, Status.ON_HOLD, Status.CLOSED},
    Status.CONTAINED: {Status.ERADICATED, Status.INVESTIGATING, Status.ON_HOLD},
    Status.ERADICATED: {Status.RECOVERED, Status.INVESTIGATING},
    Status.RECOVERED: {Status.CLOSED, Status.INVESTIGATING},
    Status.ON_HOLD: {Status.TRIAGED, Status.INVESTIGATING, Status.CLOSED},
    Status.CLOSED: {Status.INVESTIGATING},  # reopen
}

OPEN_STATUSES = {s for s in Status if s is not Status.CLOSED}

CATEGORIES = {
    "phishing", "brute_force", "malware", "ransomware", "suspicious_login",
    "data_exposure", "vulnerability", "policy_violation", "other",
}
SOURCES = {"siem", "edr", "email_gateway", "user_report", "threat_intel", "manual", "other"}
IOC_TYPES = {"ipv4", "domain", "url", "email", "md5", "sha1", "sha256", "filename"}
IOC_VERDICTS = {"unknown", "suspicious", "malicious", "benign"}
CONFIDENCE = {"low", "medium", "high"}

_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9\-_]{0,39}$")


def _clean_text(value, field_name: str, *, min_len: int, max_len: int) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    cleaned = " ".join(value.strip().split())
    if not (min_len <= len(cleaned) <= max_len):
        raise ValidationError(
            f"{field_name} must be {min_len}-{max_len} characters (got {len(cleaned)})")
    return cleaned


def validate_tags(tags) -> list[str]:
    if tags is None:
        return []
    if not isinstance(tags, (list, tuple)):
        raise ValidationError("tags must be a list")
    out: list[str] = []
    for tag in tags:
        normalised = str(tag).strip().lower()
        if not _TAG_RE.match(normalised):
            raise ValidationError(f"invalid tag: {tag!r}")
        if normalised not in out:
            out.append(normalised)
    if len(out) > 20:
        raise ValidationError("at most 20 tags are allowed")
    return out


def validate_assets(assets) -> list[str]:
    if assets is None:
        return []
    if not isinstance(assets, (list, tuple)):
        raise ValidationError("affected_assets must be a list")
    out = []
    for asset in assets:
        cleaned = _clean_text(str(asset), "affected_asset", min_len=1, max_len=120)
        if cleaned not in out:
            out.append(cleaned)
    if len(out) > 50:
        raise ValidationError("at most 50 affected assets are allowed")
    return out


@dataclass
class Incident:
    id: str
    title: str
    description: str
    severity: Severity
    status: Status
    category: str
    source: str
    reporter: str
    assignee: str | None
    affected_assets: list[str]
    tags: list[str]
    created_at: datetime
    updated_at: datetime
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    due_ack_at: datetime | None = None
    due_resolve_at: datetime | None = None

    @property
    def is_open(self) -> bool:
        return self.status in OPEN_STATUSES

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["priority"] = self.severity.priority_label
        data["status"] = self.status.value
        data["is_open"] = self.is_open
        for key in ("created_at", "updated_at", "acknowledged_at", "resolved_at",
                    "closed_at", "due_ack_at", "due_resolve_at"):
            data[key] = iso(getattr(self, key))
        return data


@dataclass
class IOC:
    id: int | None
    incident_id: str
    type: str
    value: str
    verdict: str = "unknown"
    confidence: str = "medium"
    notes: str = ""
    first_seen_at: datetime = field(default_factory=utcnow)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["first_seen_at"] = iso(self.first_seen_at)
        return data


@dataclass
class TimelineEvent:
    id: int | None
    incident_id: str
    at: datetime
    actor: str
    kind: str
    message: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["at"] = iso(self.at)
        return data


@dataclass
class PlaybookRun:
    id: int | None
    incident_id: str
    playbook_id: str
    status: str  # in_progress | completed | abandoned
    steps: list[dict]  # [{step_id, title, phase, done, done_by, done_at, note}]
    started_at: datetime
    completed_at: datetime | None = None

    @property
    def progress_percent(self) -> int:
        if not self.steps:
            return 100
        done = sum(1 for s in self.steps if s.get("done"))
        return round(done * 100 / len(self.steps))

    def to_dict(self) -> dict:
        data = asdict(self)
        data["started_at"] = iso(self.started_at)
        data["completed_at"] = iso(self.completed_at)
        data["progress_percent"] = self.progress_percent
        return data


def validate_incident_payload(payload: dict) -> dict:
    """Validate/normalise a create-incident payload. Raises ValidationError."""
    if not isinstance(payload, dict):
        raise ValidationError("payload must be a JSON object")
    title = _clean_text(payload.get("title", ""), "title", min_len=5, max_len=160)
    description = _clean_text(payload.get("description", ""), "description",
                              min_len=10, max_len=4000)
    try:
        severity = Severity(str(payload.get("severity", "medium")).lower())
    except ValueError:
        raise ValidationError(
            f"severity must be one of {[s.value for s in Severity]}") from None
    category = str(payload.get("category", "other")).lower()
    if category not in CATEGORIES:
        raise ValidationError(f"category must be one of {sorted(CATEGORIES)}")
    source = str(payload.get("source", "manual")).lower()
    if source not in SOURCES:
        raise ValidationError(f"source must be one of {sorted(SOURCES)}")
    reporter = _clean_text(payload.get("reporter", "soc-analyst"), "reporter",
                           min_len=2, max_len=80)
    assignee_raw = payload.get("assignee")
    assignee = (_clean_text(assignee_raw, "assignee", min_len=2, max_len=80)
                if assignee_raw else None)
    return {
        "title": title, "description": description, "severity": severity,
        "category": category, "source": source, "reporter": reporter,
        "assignee": assignee,
        "affected_assets": validate_assets(payload.get("affected_assets")),
        "tags": validate_tags(payload.get("tags")),
    }
