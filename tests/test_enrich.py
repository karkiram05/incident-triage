"""Lookup tests with a fake network.

The VirusTotal and AbuseIPDB answers below are shaped like the examples in
their API documentation (docs.virustotal.com/reference/ip-object,
docs.abuseipdb.com); they are not real lookups. The CIRCL answers match the
live API as seen on 1 January 2027.
"""
import json

import pytest

from incident_triage.enrich import (
    AbuseIPDB,
    Cache,
    CirclHashlookup,
    Lookup,
    VirusTotal,
    enrich,
    hash_kind,
    why_not_public,
)
from incident_triage.models import Evidence

SHA = "38f4384643b3fa0de714d2367b712c2e0fa1c89e2cfd131ae6b831ad962b1033"


def evidence(ips=(), hashes=()):
    return Evidence(1, "t", "High", None, None, [], [], list(ips), list(hashes), [], [], [], [])


class FakeNet:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, url, headers, timeout=10):
        self.calls.append((url, headers))
        for part, answer in self.answers.items():
            if part in url:
                return answer
        return 404, {}


def test_hash_kinds():
    assert hash_kind(SHA) == "sha256"
    assert hash_kind("a" * 40) == "sha1"
    assert hash_kind("A" * 32) == "md5"
    assert hash_kind("not-a-hash") is None


@pytest.mark.parametrize("ip, sent", [
    ("8.8.8.8", True), ("10.0.0.4", False), ("192.168.1.2", False), ("127.0.0.1", False),
    ("203.0.113.1", False), ("169.254.1.1", False), ("::1", False), ("fe80::1", False), ("nonsense", False),
])
def test_only_public_addresses_leave_the_machine(ip, sent):
    assert (why_not_public(ip) is None) == sent


def test_private_ip_is_never_sent(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    net = FakeNet({})
    results = enrich(evidence(ips=["10.0.0.4"]), [AbuseIPDB(fetch=net)])
    assert net.calls == []
    assert results[0].verdict == "skipped"


def test_circl_known_file():
    body = {"FileName": "wow64_example.manifest", "source": "NSRL", "hashlookup:trust": 50}
    lookup = CirclHashlookup(fetch=FakeNet({"hashlookup": (200, body)})).lookup("md5", "a" * 32)
    assert lookup.verdict == "known-file"
    assert "NSRL" in lookup.summary and "trust 50" in lookup.summary


def test_circl_unknown_file_is_not_called_bad():
    net = FakeNet({"hashlookup": (404, {"message": "Non existing SHA-256"})})
    lookup = CirclHashlookup(fetch=net).lookup("sha256", SHA)
    assert lookup.verdict == "unknown"
    assert net.calls[0][0] == f"https://hashlookup.circl.lu/lookup/sha256/{SHA}"


def test_virustotal_ip(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "secret-key")
    body = {"data": {"attributes": {"as_owner": "EXAMPLE-AS", "last_analysis_stats":
            {"harmless": 60, "malicious": 4, "suspicious": 1, "timeout": 0, "undetected": 29}}}}
    net = FakeNet({"ip_addresses/8.8.8.8": (200, body)})
    lookup = VirusTotal(fetch=net).lookup("ip", "8.8.8.8")
    assert lookup.verdict == "malicious"
    assert lookup.summary == "4 of 94 engines flag it as malicious, 1 as suspicious (EXAMPLE-AS)"
    assert net.calls[0][1] == {"x-apikey": "secret-key"}
    assert "secret-key" not in json.dumps(lookup.__dict__)


def test_virustotal_one_engine_is_only_suspicious(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "k")
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "harmless": 70, "undetected": 0}}}}
    assert VirusTotal(fetch=FakeNet({"files/": (200, body)})).lookup("sha256", SHA).verdict == "suspicious"


def test_virustotal_quota_is_an_error_not_a_verdict(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "k")
    results = enrich(evidence(hashes=[SHA]), [VirusTotal(fetch=FakeNet({"files/": (429, {})}), sleep=lambda s: None)])
    assert results[0].verdict == "error" and "quota" in results[0].summary


def test_virustotal_waits_between_calls(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "k")
    waits, clock = [], iter([0.0, 1.0, 16.0])
    provider = VirusTotal(fetch=FakeNet({}), sleep=waits.append, clock=lambda: next(clock))
    provider.lookup("sha256", SHA)
    provider.lookup("sha256", "b" * 64)
    assert waits == [14.0]


def test_abuseipdb(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "k")
    body = {"data": {"ipAddress": "8.8.4.4", "abuseConfidenceScore": 100, "totalReports": 1, "countryCode": "CN",
                     "isp": "Example ISP", "usageType": "Data Center/Web Hosting/Transit", "isWhitelisted": False}}
    net = FakeNet({"api.abuseipdb.com": (200, body)})
    lookup = AbuseIPDB(fetch=net).lookup("ip", "8.8.4.4")
    assert lookup.verdict == "malicious"
    assert "ipAddress=8.8.4.4" in net.calls[0][0] and "maxAgeInDays=90" in net.calls[0][0]
    assert net.calls[0][1] == {"Key": "k"}


def test_missing_key_is_reported_not_fatal(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    net = FakeNet({})
    results = enrich(evidence(hashes=[SHA]), [VirusTotal(fetch=net)])
    assert net.calls == []
    assert results[0].summary == "Set VT_API_KEY to use it"


def test_cache_saves_quota(tmp_path):
    cache = Cache(tmp_path / "lookups.json", now=lambda: 1000.0)
    net = FakeNet({"hashlookup": (404, {})})
    provider = CirclHashlookup(fetch=net)
    enrich(evidence(hashes=[SHA]), [provider], cache)
    enrich(evidence(hashes=[SHA]), [provider], Cache(tmp_path / "lookups.json", now=lambda: 2000.0))
    assert len(net.calls) == 1
    stale = Cache(tmp_path / "lookups.json", now=lambda: 1000.0 + 25 * 3600)
    assert stale.get("circl-hashlookup", "sha256", SHA) is None


def test_network_failure_becomes_an_error_row():
    def broken(url, headers, timeout=10):
        raise OSError("connection refused")
    results = enrich(evidence(hashes=[SHA]), [CirclHashlookup(fetch=broken)])
    assert results == [Lookup("circl-hashlookup", "sha256", SHA, "error", "connection refused")]
