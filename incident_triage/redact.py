"""Mask personal and tenant details before rows are saved or shared.

Applied by `triage export`, so saved incidents can go into a repository: email
addresses, public IP addresses and Azure tenant or subscription IDs are
replaced by stable placeholders, the same value always getting the same one.
Private (RFC 1918) addresses and lab names are kept, because they are the
evidence.
"""
from __future__ import annotations

import ipaddress
import json
import re

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
SUBSCRIPTION = re.compile(r"(?i)(/subscriptions/)([0-9a-f-]{36})")
TENANT = re.compile(r"(?i)((?:Aad)?TenantId[^0-9a-z]{1,6})([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")


class Redactor:
    def __init__(self):
        self.emails: dict[str, str] = {}
        self.ips: dict[str, str] = {}
        self.guids: dict[str, str] = {}

    def text(self, value: str) -> str:
        value = EMAIL.sub(self._email, value)
        value = self._parts(value)
        value = IPV4.sub(self._ip, value)
        value = SUBSCRIPTION.sub(lambda m: m.group(1) + self._guid(m.group(2)), value)
        value = TENANT.sub(lambda m: m.group(1) + self._guid(m.group(2)), value)
        return value

    def rows(self, rows: list[dict]) -> list[dict]:
        for row in rows:
            for account in _accounts(row.get("Entities")):
                name, suffix = account.get("Name"), account.get("UPNSuffix")
                if name and suffix:
                    self._email_value(f"{name}@{suffix}")
        return json.loads(self.text(json.dumps(rows, default=str)))

    def _parts(self, value: str) -> str:
        """Sentinel also writes a cloud account as Name + UPNSuffix, so mask the parts on their own too."""
        for found, placeholder in self.emails.items():
            local, _, domain = found.partition("@")
            new_local, _, new_domain = placeholder.partition("@")
            value = re.sub(rf"(?i)(?<![\w.-]){re.escape(local)}(?![\w-])", new_local, value)
            value = re.sub(rf"(?i)(?<![\w.-]){re.escape(domain)}(?![\w-])", new_domain, value)
        return value

    def _email(self, match: re.Match) -> str:
        return self._email_value(match.group(0))

    def _email_value(self, found: str) -> str:
        found = found.lower()
        if found.endswith("@example.com"):
            return found
        return self.emails.setdefault(found, f"user{len(self.emails) + 1}@example.com")

    def _ip(self, match: re.Match) -> str:
        found = match.group(0)
        try:
            address = ipaddress.ip_address(found)
        except ValueError:
            return found
        if address.is_private or address.is_loopback or address.is_unspecified or found.startswith("203.0.113."):
            return found
        return self.ips.setdefault(found, f"203.0.113.{len(self.ips) + 1}")

    def _guid(self, found: str) -> str:
        found = found.lower()
        if found.startswith("00000000-0000-0000-0000-"):
            return found
        return self.guids.setdefault(found, f"00000000-0000-0000-0000-{len(self.guids) + 1:012d}")


def _accounts(raw) -> list[dict]:
    try:
        items = json.loads(raw) if isinstance(raw, str) else raw
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []
    return [i for i in items if isinstance(i, dict) and str(i.get("Type", "")).lower() == "account"]
