"""Synthetic demo data. Every record here is fictional.

IP addresses are from the RFC 5737 documentation ranges and domains use
example.* so nothing points at a real organisation or host.
"""
from __future__ import annotations

from datetime import timedelta

from .models import utcnow
from .services import IncidentService

SYNTHETIC_INCIDENTS = [
    {
        "title": "[Synthetic] Phishing email impersonating payroll",
        "description": "Fictional demo record: staff reported an email asking them "
                       "to update bank details via an external link.",
        "severity": "medium", "category": "phishing", "source": "user_report",
        "reporter": "demo-user", "assignee": "demo-analyst",
        "affected_assets": ["mailbox:demo-user@example.com"],
        "tags": ["synthetic", "payroll"],
        "iocs": [
            {"type": "domain", "value": "payroll-update.example.net",
             "verdict": "malicious", "confidence": "high",
             "notes": "Fictional sender domain."},
            {"type": "ipv4", "value": "192.0.2.45", "verdict": "suspicious",
             "confidence": "medium", "notes": "RFC 5737 documentation address."},
        ],
        "playbook": True, "advance_to": "investigating",
    },
    {
        "title": "[Synthetic] Repeated failed VPN sign-ins",
        "description": "Fictional demo record: 400 failed sign-ins against the "
                       "VPN gateway in 30 minutes, no successes.",
        "severity": "high", "category": "brute_force", "source": "siem",
        "reporter": "siem-rule-auth-01", "assignee": "demo-analyst",
        "affected_assets": ["vpn-gateway-01"],
        "tags": ["synthetic", "vpn"],
        "iocs": [
            {"type": "ipv4", "value": "198.51.100.23", "verdict": "malicious",
             "confidence": "high", "notes": "RFC 5737 documentation address."},
        ],
        "playbook": True, "advance_to": "triaged",
    },
    {
        "title": "[Synthetic] EDR malware detection on a workstation",
        "description": "Fictional demo record: EDR quarantined a suspicious "
                       "executable downloaded from a file-sharing link.",
        "severity": "high", "category": "malware", "source": "edr",
        "reporter": "edr-console", "assignee": None,
        "affected_assets": ["WS-DEMO-014"],
        "tags": ["synthetic", "endpoint"],
        "iocs": [
            {"type": "sha256",
             "value": "a" * 64, "verdict": "suspicious", "confidence": "low",
             "notes": "Placeholder hash for the demo record."},
            {"type": "filename", "value": "invoice-demo.exe",
             "verdict": "suspicious", "confidence": "medium", "notes": "Fictional file."},
        ],
        "playbook": False, "advance_to": None,
    },
    {
        "title": "[Synthetic] Ransomware readiness tabletop finding",
        "description": "Fictional demo record: tabletop exercise found backup "
                       "restore tests were overdue for the file server.",
        "severity": "low", "category": "ransomware", "source": "manual",
        "reporter": "demo-analyst", "assignee": "demo-analyst",
        "affected_assets": ["file-server-01", "backup-console"],
        "tags": ["synthetic", "readiness", "backups"],
        "iocs": [],
        "playbook": True, "advance_to": "triaged",
    },
]


def seed(service: IncidentService) -> list[str]:
    """Insert the synthetic incidents. Returns created incident ids."""
    now = utcnow()
    created: list[str] = []
    for index, spec in enumerate(SYNTHETIC_INCIDENTS):
        created_at = now - timedelta(minutes=(len(SYNTHETIC_INCIDENTS) - index) * 25)
        payload = {k: v for k, v in spec.items()
                   if k not in {"iocs", "playbook", "advance_to"}}
        incident = service.create_incident(payload, now=created_at)
        for ioc in spec["iocs"]:
            service.add_ioc(incident.id, ioc, actor="demo-analyst", now=created_at)
        if spec["playbook"]:
            service.start_playbook(incident.id, actor="demo-analyst", now=created_at)
        target = spec["advance_to"]
        if target in {"triaged", "investigating"}:
            service.transition(incident.id, "triaged", "demo-analyst",
                               now=created_at + timedelta(minutes=10))
        if target == "investigating":
            service.transition(incident.id, "investigating", "demo-analyst",
                               now=created_at + timedelta(minutes=25))
        created.append(incident.id)
    return created
