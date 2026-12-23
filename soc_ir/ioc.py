"""Indicator of compromise (IOC) validation, normalisation and defanging.

Defensive use only: indicators are stored and reported, never contacted.
Sample/documentation values use RFC 5737 addresses (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) and example domains.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from .errors import ValidationError
from .models import CONFIDENCE, IOC_TYPES, IOC_VERDICTS

_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$")
_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}


def defang(value: str) -> str:
    """Make an indicator safe to share in a report (hxxp, [.])."""
    out = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return out.replace(".", "[.]").replace("@", "[@]")


def refang(value: str) -> str:
    out = value.strip().replace("[.]", ".").replace("(.)", ".").replace("[@]", "@")
    return out.replace("hxxps://", "https://").replace("hxxp://", "http://")


def normalise_ioc(ioc_type: str, raw_value: str) -> str:
    ioc_type = str(ioc_type).lower().strip()
    if ioc_type not in IOC_TYPES:
        raise ValidationError(f"ioc type must be one of {sorted(IOC_TYPES)}")
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValidationError("ioc value must be a non-empty string")
    value = refang(raw_value)

    if ioc_type == "ipv4":
        try:
            addr = ipaddress.IPv4Address(value)
        except ValueError:
            raise ValidationError(f"invalid IPv4 address: {raw_value!r}") from None
        return str(addr)
    if ioc_type == "domain":
        value = value.lower().rstrip(".")
        if not _DOMAIN_RE.match(value):
            raise ValidationError(f"invalid domain: {raw_value!r}")
        return value
    if ioc_type == "url":
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValidationError(f"invalid URL: {raw_value!r}")
        host = parsed.hostname.lower()
        if not (_DOMAIN_RE.match(host) or _is_ipv4(host)):
            raise ValidationError(f"invalid URL host: {raw_value!r}")
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or "/"
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{parsed.scheme}://{host}{port}{path}{query}"
    if ioc_type == "email":
        value = value.lower()
        if not _EMAIL_RE.match(value):
            raise ValidationError(f"invalid email address: {raw_value!r}")
        return value
    if ioc_type in _HASH_LENGTHS:
        value = value.lower()
        expected = _HASH_LENGTHS[ioc_type]
        if len(value) != expected or not re.fullmatch(r"[0-9a-f]+", value):
            raise ValidationError(
                f"{ioc_type} hash must be {expected} hex characters")
        return value
    # filename
    if len(value) > 255 or "/" in value or "\\" in value or "\x00" in value:
        raise ValidationError("filename must be a bare file name (no path)")
    return value


def _is_ipv4(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def validate_ioc_payload(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ValidationError("payload must be a JSON object")
    ioc_type = str(payload.get("type", "")).lower().strip()
    value = normalise_ioc(ioc_type, payload.get("value", ""))
    verdict = str(payload.get("verdict", "unknown")).lower()
    if verdict not in IOC_VERDICTS:
        raise ValidationError(f"verdict must be one of {sorted(IOC_VERDICTS)}")
    confidence = str(payload.get("confidence", "medium")).lower()
    if confidence not in CONFIDENCE:
        raise ValidationError(f"confidence must be one of {sorted(CONFIDENCE)}")
    notes = str(payload.get("notes", "")).strip()
    if len(notes) > 1000:
        raise ValidationError("notes must be at most 1000 characters")
    return {"type": ioc_type, "value": value, "verdict": verdict,
            "confidence": confidence, "notes": notes}
