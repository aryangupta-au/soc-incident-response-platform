"""Configuration from a JSON file and/or environment variables.

No secrets are required by this application. Do not put credentials in
the config file; it only holds paths, bind settings and SLA targets.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ValidationError
from .models import Severity
from .sla import DEFAULT_SLA_MINUTES


@dataclass
class Config:
    db_path: str = "soc_ir.db"
    host: str = "127.0.0.1"
    port: int = 8765
    organisation: str = "Example SOC (fictional)"
    sla_minutes: dict = field(default_factory=lambda: dict(DEFAULT_SLA_MINUTES))

    @classmethod
    def load(cls, path: str | None = None, env: dict | None = None) -> "Config":
        env = os.environ if env is None else env
        data: dict = {}
        config_path = path or env.get("SOC_IR_CONFIG")
        if config_path:
            file = Path(config_path)
            if not file.exists():
                raise ValidationError(f"config file not found: {config_path}")
            try:
                data = json.loads(file.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValidationError(f"invalid JSON in config: {exc}") from None
            if not isinstance(data, dict):
                raise ValidationError("config must be a JSON object")
        cfg = cls(
            db_path=str(data.get("db_path", cls.db_path)),
            host=str(data.get("host", cls.host)),
            port=int(data.get("port", cls.port)),
            organisation=str(data.get("organisation", cls.organisation)),
        )
        if "sla_minutes" in data:
            cfg.sla_minutes = parse_sla_table(data["sla_minutes"])
        # Environment wins over file, matching twelve-factor practice.
        cfg.db_path = env.get("SOC_IR_DB", cfg.db_path)
        cfg.host = env.get("SOC_IR_HOST", cfg.host)
        if env.get("SOC_IR_PORT"):
            try:
                cfg.port = int(env["SOC_IR_PORT"])
            except ValueError:
                raise ValidationError("SOC_IR_PORT must be an integer") from None
        cfg.organisation = env.get("SOC_IR_ORG", cfg.organisation)
        if not (1 <= cfg.port <= 65535):
            raise ValidationError("port must be between 1 and 65535")
        return cfg


def parse_sla_table(raw) -> dict:
    if not isinstance(raw, dict):
        raise ValidationError("sla_minutes must be an object keyed by severity")
    table = dict(DEFAULT_SLA_MINUTES)
    for key, value in raw.items():
        try:
            severity = Severity(str(key).lower())
        except ValueError:
            raise ValidationError(f"unknown severity in sla_minutes: {key}") from None
        if (not isinstance(value, (list, tuple)) or len(value) != 2
                or not all(isinstance(v, int) and v > 0 for v in value)):
            raise ValidationError(
                f"sla_minutes.{key} must be [acknowledge_minutes, resolve_minutes]")
        if value[0] > value[1]:
            raise ValidationError(
                f"sla_minutes.{key}: acknowledge target must not exceed resolve target")
        table[severity] = (value[0], value[1])
    return table
