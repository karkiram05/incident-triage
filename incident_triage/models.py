from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Entity:
    kind: str
    value: str
    details: dict = field(default_factory=dict)


@dataclass
class Alert:
    id: str
    name: str
    severity: str
    start: datetime | None
    end: datetime | None
    tactics: list[str]
    techniques: list[str]
    entities: list[Entity]
    rule_id: str = ""


@dataclass
class Incident:
    number: int
    title: str
    severity: str
    status: str
    created: datetime | None
    first_activity: datetime | None
    last_activity: datetime | None
    labels: list[str]
    alert_ids: list[str]
    url: str = ""
    alerts: list[Alert] = field(default_factory=list)


@dataclass
class Evidence:
    """The facts an analyst needs first, pulled from every alert of one incident."""

    incident: int
    title: str
    severity: str
    first_seen: datetime | None
    last_seen: datetime | None
    accounts: list[str]
    hosts: list[str]
    ips: list[str]
    file_hashes: list[str]
    azure_resources: list[str]
    processes: list[str]
    techniques: list[str]
    alerts: list[str]
    unique_alerts: int = 0

    def to_dict(self) -> dict:
        data = asdict(self)
        for key in ("first_seen", "last_seen"):
            data[key] = data[key].isoformat() if data[key] else None
        return data
