"""Look up an incident's IP addresses and file hashes in threat-intelligence services.

Only the value itself leaves the machine: an IP address or a hash, never a
file, a command line or an account. Private and reserved addresses are never
sent. API keys come from environment variables and are never printed.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

SHA256 = re.compile(r"^[0-9a-f]{64}$")
SHA1 = re.compile(r"^[0-9a-f]{40}$")
MD5 = re.compile(r"^[0-9a-f]{32}$")
CACHE_HOURS = 24
USER_AGENT = "incident-triage (https://github.com/karkiram05/incident-triage)"


@dataclass
class Lookup:
    provider: str
    kind: str
    value: str
    verdict: str
    summary: str
    link: str = ""
    details: dict = field(default_factory=dict)


class LookupError_(Exception):
    pass


def hash_kind(value: str) -> str | None:
    value = value.lower()
    for name, pattern in (("sha256", SHA256), ("sha1", SHA1), ("md5", MD5)):
        if pattern.match(value):
            return name
    return None


def why_not_public(value: str) -> str | None:
    """None if the address may be sent to an outside service, otherwise the reason it may not."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "not an IP address"
    if address.is_private:
        return "private or reserved address"
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        return "local address"
    if not address.is_global:
        return "not a public address"
    return None


def get_json(url: str, headers: dict, timeout: float = 10) -> tuple[int, dict]:
    if not url.startswith("https://"):
        raise ValueError("lookups only use https")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310: https only, checked above
            return response.status, json.loads(response.read(1_000_000) or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read(100_000) or b"{}")
        except json.JSONDecodeError:
            body = {}
        return exc.code, body


class Provider:
    name = ""
    kinds: tuple[str, ...] = ()
    key_variable = ""
    min_interval = 0.0

    def __init__(self, fetch=get_json, sleep=time.sleep, clock=time.monotonic):
        self.fetch, self.sleep, self.clock = fetch, sleep, clock
        self.key = os.environ.get(self.key_variable, "") if self.key_variable else ""
        self._last = None

    @property
    def ready(self) -> bool:
        return not self.key_variable or bool(self.key)

    def _wait(self):
        if self.min_interval and self._last is not None:
            gap = self.min_interval - (self.clock() - self._last)
            if gap > 0:
                self.sleep(gap)
        self._last = self.clock()

    def lookup(self, kind: str, value: str) -> Lookup:
        self._wait()
        return self._lookup(kind, value)

    def _lookup(self, kind: str, value: str) -> Lookup:
        raise NotImplementedError


class CirclHashlookup(Provider):
    """CIRCL hashlookup: is this a known file from a software vendor? Free, no key."""

    name = "circl-hashlookup"
    kinds = ("sha256", "sha1", "md5")

    def _lookup(self, kind, value):
        status, body = self.fetch(f"https://hashlookup.circl.lu/lookup/{kind}/{value}", {})
        link = f"https://hashlookup.circl.lu/lookup/{kind}/{value}"
        if status == 404:
            return Lookup(self.name, kind, value, "unknown", "Not in CIRCL's list of known files", link)
        if status != 200:
            raise LookupError_(f"{self.name} answered {status}")
        name = body.get("FileName") or body.get("filename") or ""
        trust = body.get("hashlookup:trust")
        sources = ", ".join(sorted({str(s) for s in _as_list(body.get("source"))})) or "known-file lists"
        summary = f"Known file{f' {name}' if name else ''} ({sources}"
        summary += f", trust {trust})" if trust is not None else ")"
        return Lookup(self.name, kind, value, "known-good", summary, link,
                      {"file_name": name, "trust": trust, "source": sources})


class VirusTotal(Provider):
    """VirusTotal: how many antivirus engines flag a hash or an IP. Free key, 4 lookups a minute."""

    name = "virustotal"
    kinds = ("sha256", "sha1", "md5", "ip")
    key_variable = "VT_API_KEY"
    min_interval = 15.0

    def _lookup(self, kind, value):
        path = f"ip_addresses/{value}" if kind == "ip" else f"files/{value}"
        status, body = self.fetch(f"https://www.virustotal.com/api/v3/{path}", {"x-apikey": self.key})
        link = f"https://www.virustotal.com/gui/{'ip-address' if kind == 'ip' else 'file'}/{value}"
        if status == 404:
            return Lookup(self.name, kind, value, "unknown", "VirusTotal has never seen it", link)
        if status == 429:
            raise LookupError_("VirusTotal quota used up (free keys allow 500 lookups a day)")
        if status != 200:
            raise LookupError_(f"{self.name} answered {status}")
        attributes = (body.get("data") or {}).get("attributes") or {}
        stats = attributes.get("last_analysis_stats") or {}
        malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        engines = sum(int(v) for v in stats.values() if isinstance(v, int))
        verdict = "malicious" if malicious >= 3 else "suspicious" if malicious or suspicious else "clean"
        summary = f"{malicious} of {engines} engines flag it as malicious"
        if suspicious:
            summary += f", {suspicious} as suspicious"
        extra = attributes.get("meaningful_name") if kind != "ip" else attributes.get("as_owner")
        if extra:
            summary += f" ({extra})"
        return Lookup(self.name, kind, value, verdict, summary, link,
                      {"malicious": malicious, "suspicious": suspicious, "engines": engines})


class AbuseIPDB(Provider):
    """AbuseIPDB: how often an IP address has been reported for attacks. Free key, 1,000 checks a day."""

    name = "abuseipdb"
    kinds = ("ip",)
    key_variable = "ABUSEIPDB_API_KEY"
    min_interval = 1.0

    def _lookup(self, kind, value):
        query = urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90})
        status, body = self.fetch(f"https://api.abuseipdb.com/api/v2/check?{query}", {"Key": self.key})
        link = f"https://www.abuseipdb.com/check/{value}"
        if status == 429:
            raise LookupError_("AbuseIPDB quota used up")
        if status != 200:
            raise LookupError_(f"{self.name} answered {status}")
        data = body.get("data") or {}
        score = int(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))
        verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
        owner = ", ".join(str(p) for p in (data.get("isp"), data.get("usageType"), data.get("countryCode")) if p)
        summary = f"Abuse score {score}/100 from {reports} reports in 90 days" + (f" ({owner})" if owner else "")
        return Lookup(self.name, kind, value, verdict, summary, link,
                      {"score": score, "reports": reports, "whitelisted": bool(data.get("isWhitelisted"))})


PROVIDERS = (CirclHashlookup, VirusTotal, AbuseIPDB)


class Cache:
    """Lookups kept on disk for a day, outside the repository, so repeated runs spend no quota."""

    def __init__(self, path: Path | None = None, hours: float = CACHE_HOURS, now=time.time):
        self.path = path or Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "incident-triage" / "lookups.json"
        self.seconds, self.now = hours * 3600, now
        try:
            self.data = json.loads(self.path.read_text())
        except (OSError, json.JSONDecodeError):
            self.data = {}

    def get(self, provider: str, kind: str, value: str) -> Lookup | None:
        entry = self.data.get(f"{provider}:{kind}:{value}")
        if entry and self.now() - entry["at"] < self.seconds:
            return Lookup(**entry["lookup"])
        return None

    def put(self, lookup: Lookup):
        self.data[f"{lookup.provider}:{lookup.kind}:{lookup.value}"] = {"at": self.now(), "lookup": asdict(lookup)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data))


def targets(evidence) -> list[tuple[str, str]]:
    found = []
    for value in evidence.file_hashes:
        kind = hash_kind(value)
        if kind:
            found.append((kind, value.lower()))
    for value in evidence.ips:
        found.append(("ip", value))
    return found


def enrich(evidence, providers=None, cache: Cache | None = None) -> list[Lookup]:
    providers = providers if providers is not None else [p() for p in PROVIDERS]
    results = []
    for kind, value in targets(evidence):
        if kind == "ip":
            reason = why_not_public(value)
            if reason:
                results.append(Lookup("-", kind, value, "skipped", f"Not sent: {reason}"))
                continue
        for provider in providers:
            if kind not in provider.kinds:
                continue
            if not provider.ready:
                results.append(Lookup(provider.name, kind, value, "skipped", f"Set {provider.key_variable} to use it"))
                continue
            cached = cache.get(provider.name, kind, value) if cache else None
            if cached:
                results.append(cached)
                continue
            try:
                lookup = provider.lookup(kind, value)
            except (LookupError_, OSError, ValueError) as exc:
                results.append(Lookup(provider.name, kind, value, "error", str(exc)))
                continue
            if cache:
                cache.put(lookup)
            results.append(lookup)
    return results


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]
