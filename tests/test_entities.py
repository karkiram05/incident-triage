import json

import pytest

from incident_triage.entities import MAX_ENTITIES, parse_entities


def test_references_are_resolved_and_duplicates_dropped():
    raw = json.dumps([
        {"$id": "1", "Type": "account", "Name": "svc-report", "NTDomain": "VM-WIN-LAB", "Sid": "S-1-5-21-1-1001"},
        {"$id": "2", "Type": "host", "HostName": "vm-win-lab", "OSFamily": "Windows"},
        {"$ref": "1"},
        {"$id": "3", "Type": "ip", "Address": "10.0.0.4"},
    ])
    entities = parse_entities(raw)
    assert [(e.kind, e.value) for e in entities] == [
        ("account", "VM-WIN-LAB\\svc-report"),
        ("host", "vm-win-lab"),
        ("ip", "10.0.0.4"),
    ]
    assert entities[0].details == {"Sid": "S-1-5-21-1-1001"}


def test_cloud_accounts_use_their_upn():
    entities = parse_entities([{"$id": "1", "Type": "account", "Name": "ram", "UPNSuffix": "example.com"}])
    assert entities[0].value == "ram@example.com"


def test_process_reads_the_image_it_points_to():
    raw = [
        {"$id": "1", "Type": "file", "Name": "powershell.exe", "Directory": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0"},
        {"$id": "2", "Type": "process", "CommandLine": "powershell.exe -enc AAAA", "ImageFile": {"$ref": "1"}},
    ]
    entities = parse_entities(raw)
    process = next(e for e in entities if e.kind == "process")
    assert process.value == "powershell.exe -enc AAAA"
    assert process.details == {"image": "powershell.exe"}


def test_hashes_are_lowercased_and_keep_the_algorithm():
    entities = parse_entities([{"Type": "filehash", "Algorithm": "SHA256", "Value": "ABCDEF"}])
    assert entities[0].value == "abcdef"
    assert entities[0].details == {"algorithm": "SHA256"}


def test_bad_values_and_unknown_types_are_skipped():
    raw = [
        {"Type": "ip", "Address": "not-an-ip"},
        {"Type": "mailbox", "MailboxPrimaryAddress": "x@example.com"},
        {"$ref": "missing"},
        "not an object",
    ]
    assert parse_entities(raw) == []


def test_reference_loops_do_not_hang():
    raw = [{"$id": "1", "$ref": "2"}, {"$id": "2", "$ref": "1"}]
    assert parse_entities(raw) == []


def test_empty_input():
    assert parse_entities(None) == []
    assert parse_entities("") == []
    assert parse_entities("[]") == []


def test_huge_input_is_refused():
    with pytest.raises(ValueError):
        parse_entities([{"Type": "ip", "Address": "10.0.0.1"}] * (MAX_ENTITIES + 1))


def test_non_array_is_refused():
    with pytest.raises(ValueError):
        parse_entities('{"Type": "ip"}')
