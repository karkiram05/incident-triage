"""Turn Sentinel's Entities JSON into a short list of facts.

SecurityAlert.Entities is a JSON array. An entity that appears twice is written
once with a "$id" and then referred to by {"$ref": "<id>"}, and entities point
at each other the same way (an account inside a process, a host inside an
account). Everything here resolves those references before reading fields.
"""
from __future__ import annotations

import json
import ipaddress

from incident_triage.models import Entity

MAX_ENTITIES = 500


def parse_entities(raw: str | list | None) -> list[Entity]:
    if not raw:
        return []
    items = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(items, list):
        raise ValueError("Entities must be a JSON array")
    if len(items) > MAX_ENTITIES:
        raise ValueError(f"More than {MAX_ENTITIES} entities in one alert")

    by_id = {}
    for item in items:
        if isinstance(item, dict) and "$id" in item:
            by_id[item["$id"]] = item

    def resolve(item):
        seen = set()
        while isinstance(item, dict) and "$ref" in item:
            ref = item["$ref"]
            if ref in seen or ref not in by_id:
                return None
            seen.add(ref)
            item = by_id[ref]
        return item if isinstance(item, dict) else None

    entities = []
    for item in items:
        item = resolve(item)
        if item is None:
            continue
        entity = _read(item, resolve)
        if entity and entity not in entities:
            entities.append(entity)
    return entities


def _read(item: dict, resolve) -> Entity | None:
    kind = str(item.get("Type", "")).lower()

    if kind == "account":
        name = item.get("Name") or item.get("FullName") or ""
        upn = item.get("UPNSuffix")
        domain = item.get("NTDomain")
        if upn and "@" not in name:
            value = f"{name}@{upn}"
        elif domain and "\\" not in name:
            value = f"{domain}\\{name}"
        else:
            value = name
        if not value:
            return None
        details = {k: item[k] for k in ("Sid", "AadUserId", "ObjectGuid") if item.get(k)}
        return Entity("account", value, details)

    if kind == "host":
        name = item.get("HostName") or item.get("NetBiosName") or ""
        if item.get("DnsDomain") and name and "." not in name:
            name = f"{name}.{item['DnsDomain']}"
        if not name:
            return None
        details = {k: item[k] for k in ("OSFamily", "AzureID") if item.get(k)}
        return Entity("host", name, details)

    if kind == "ip":
        address = str(item.get("Address", ""))
        try:
            ipaddress.ip_address(address)
        except ValueError:
            return None
        return Entity("ip", address)

    if kind == "filehash":
        value = str(item.get("Value", "")).lower()
        if not value:
            return None
        return Entity("filehash", value, {"algorithm": item.get("Algorithm", "")})

    if kind == "azure-resource":
        resource = item.get("ResourceId", "")
        return Entity("azure-resource", resource) if resource else None

    if kind == "process":
        command = item.get("CommandLine") or ""
        image = resolve(item.get("ImageFile")) or {}
        name = image.get("Name") or ""
        value = command or name
        return Entity("process", value, {"image": name} if name else {}) if value else None

    if kind == "file":
        name = item.get("Name") or ""
        directory = item.get("Directory") or ""
        value = f"{directory.rstrip(chr(92))}\\{name}" if directory else name
        return Entity("file", value) if value else None

    return None
