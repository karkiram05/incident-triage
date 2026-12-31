from __future__ import annotations

from incident_triage.models import Evidence, Incident

KINDS = {
    "account": "accounts",
    "host": "hosts",
    "ip": "ips",
    "filehash": "file_hashes",
    "azure-resource": "azure_resources",
    "process": "processes",
}


def collect(incident: Incident) -> Evidence:
    """One incident's facts, de-duplicated across its alerts, in the order first seen."""
    found = {field: [] for field in KINDS.values()}
    techniques: list[str] = []

    for alert in incident.alerts:
        for entity in alert.entities:
            field = KINDS.get(entity.kind)
            if field and entity.value.lower() not in {v.lower() for v in found[field]}:
                found[field].append(entity.value)
        for technique in alert.techniques:
            if technique not in techniques:
                techniques.append(technique)

    unique = {(a.rule_id or a.name, a.start, tuple(sorted((e.kind, e.value) for e in a.entities)))
              for a in incident.alerts}
    names: list[str] = []
    for alert in incident.alerts:
        if alert.name not in names:
            names.append(alert.name)

    starts = [a.start for a in incident.alerts if a.start]
    ends = [a.end for a in incident.alerts if a.end]
    return Evidence(
        incident=incident.number,
        title=incident.title,
        severity=incident.severity,
        first_seen=min(starts) if starts else incident.first_activity,
        last_seen=max(ends) if ends else incident.last_activity,
        techniques=techniques,
        alerts=names,
        unique_alerts=len(unique),
        **found,
    )
