"""Read incidents and alerts from a Sentinel workspace. Read-only by design."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from incident_triage.entities import parse_entities
from incident_triage.models import Alert, Incident

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

INCIDENTS_QUERY = """
SecurityIncident
| where CreatedTime > ago({hours}h)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| project IncidentNumber, Title, Severity, Status, CreatedTime, FirstActivityTime, LastActivityTime,
    Labels, AlertIds, IncidentUrl
| order by IncidentNumber desc
"""

INCIDENT_QUERY = """
SecurityIncident
| where IncidentNumber == {number}
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| project IncidentNumber, Title, Severity, Status, CreatedTime, FirstActivityTime, LastActivityTime,
    Labels, AlertIds, IncidentUrl
"""

ALERTS_QUERY = """
SecurityAlert
| where SystemAlertId in ({ids})
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| project SystemAlertId, AlertName, AlertSeverity, StartTime, EndTime, Tactics, Techniques, Entities,
    RuleId = tostring(parse_json(ExtendedProperties)["Analytic Rule Ids"])
"""


MARKER = re.compile(r"\s*// triage:(\S+) (.+) (\S+Z) (\S+Z)\s*\n")


def context_key(query: str) -> str | None:
    """Context queries start with `// triage:<name> <value> <start> <end>`, which names their saved rows."""
    match = MARKER.match(query)
    return "|".join(match.groups()) if match else None


class Source(Protocol):
    def run(self, query: str, days: int) -> list[dict]: ...


class Recorder:
    """Passes queries through and keeps the context rows, so `triage export --context` can save them."""

    def __init__(self, source):
        self.source, self.context = source, {}

    def run(self, query: str, days: int) -> list[dict]:
        rows = self.source.run(query, days)
        key = context_key(query)
        if key:
            self.context[key] = rows
        return rows


class SentinelSource:
    """Runs KQL against a Log Analytics workspace with the caller's Azure sign-in."""

    def __init__(self, workspace_id: str, credential=None):
        if not GUID.match(workspace_id):
            raise ValueError("The workspace ID is the workspace's GUID (Log Analytics > Overview > Workspace ID)")
        from azure.identity import DefaultAzureCredential
        from azure.monitor.query import LogsQueryClient

        self.workspace_id = workspace_id
        self.client = LogsQueryClient(credential or DefaultAzureCredential())

    def run(self, query: str, days: int) -> list[dict]:
        from azure.monitor.query import LogsQueryStatus

        result = self.client.query_workspace(self.workspace_id, query, timespan=timedelta(days=days))
        if result.status != LogsQueryStatus.SUCCESS:
            raise RuntimeError(f"Query returned partial results: {result.partial_error}")
        rows = []
        for table in result.tables:
            for row in table.rows:
                rows.append(dict(zip(table.columns, row)))
        return rows


class FileSource:
    """Replays rows saved with `triage export`, for tests and offline demos."""

    def __init__(self, path: str | Path):
        data = json.loads(Path(path).read_text())
        self.incidents = data["incidents"]
        self.alerts = data["alerts"]
        self.context = data.get("context", {})

    def run(self, query: str, days: int) -> list[dict]:
        key = context_key(query)
        if key:
            if key in self.context:
                return self.context[key]
            # A window that ran up to "now" ended at the export time, which a replay cannot know.
            start = key.rsplit("|", 1)[0] + "|"
            return next((rows for saved, rows in self.context.items() if saved.startswith(start)), [])
        if query.lstrip().startswith("SecurityIncident"):
            match = re.search(r"IncidentNumber == (\d+)", query)
            if match:
                return [r for r in self.incidents if r["IncidentNumber"] == int(match.group(1))]
            return sorted(self.incidents, key=lambda r: r["IncidentNumber"], reverse=True)
        ids = set(re.findall(r'"([0-9a-fA-F-]{36})"', query))
        return [r for r in self.alerts if r["SystemAlertId"] in ids]


def list_incidents(source: Source, hours: int = 24) -> list[Incident]:
    if not 1 <= hours <= 24 * 90:
        raise ValueError("hours must be between 1 and 2160")
    rows = source.run(INCIDENTS_QUERY.format(hours=int(hours)), days=hours // 24 + 1)
    return [_incident(r) for r in rows]


def get_incident(source: Source, number: int, days: int = 30) -> Incident:
    rows = source.run(INCIDENT_QUERY.format(number=int(number)), days=days)
    if not rows:
        raise LookupError(f"No incident {number} in the last {days} days")
    incident = _incident(rows[0])
    incident.alerts = get_alerts(source, incident.alert_ids, days=days)
    return incident


def get_alerts(source: Source, alert_ids: list[str], days: int = 30) -> list[Alert]:
    ids = [a for a in alert_ids if GUID.match(a)]
    if len(ids) != len(alert_ids):
        raise ValueError("Alert IDs must be GUIDs")
    if not ids:
        return []
    quoted = ", ".join(f'"{a}"' for a in ids)
    rows = source.run(ALERTS_QUERY.format(ids=quoted), days=days)
    alerts = [_alert(r) for r in rows]
    return sorted(alerts, key=lambda a: a.start or datetime.max.replace(tzinfo=timezone.utc))


def _incident(row: dict) -> Incident:
    labels = [label.get("labelName", "") for label in _json_list(row.get("Labels"))]
    return Incident(
        number=int(row["IncidentNumber"]),
        title=row.get("Title") or "",
        severity=row.get("Severity") or "",
        status=row.get("Status") or "",
        created=_time(row.get("CreatedTime")),
        first_activity=_time(row.get("FirstActivityTime")),
        last_activity=_time(row.get("LastActivityTime")),
        labels=[label for label in labels if label],
        alert_ids=[str(a) for a in _json_list(row.get("AlertIds"))],
        url=row.get("IncidentUrl") or "",
    )


def _alert(row: dict) -> Alert:
    return Alert(
        id=row["SystemAlertId"],
        name=row.get("AlertName") or "",
        severity=row.get("AlertSeverity") or "",
        start=_time(row.get("StartTime")),
        end=_time(row.get("EndTime")),
        tactics=_split(row.get("Tactics")),
        techniques=[str(t) for t in _json_list(row.get("Techniques"))],
        entities=parse_entities(row.get("Entities")),
        rule_id=_rule_id(row.get("RuleId")),
    )


def _rule_id(value) -> str:
    ids = _json_list(value)
    if ids:
        return str(ids[0])
    return str(value or "")


def _json_list(value) -> list:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return []
    return parsed if isinstance(parsed, list) else []


def _split(value) -> list[str]:
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


def _time(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).replace("Z", "+00:00")
    if "." in text:
        head, _, tail = text.partition(".")
        digits = "".join(c for c in tail if c.isdigit())
        zone = tail[len(digits):]
        text = f"{head}.{digits[:6]}{zone}"
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
