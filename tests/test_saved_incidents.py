"""Tests on real incidents from the lab, saved with `triage export` on 31 December 2026."""
import json
from pathlib import Path

import pytest

from incident_triage.cli import main
from incident_triage.evidence import collect
from incident_triage.redact import Redactor
from incident_triage.sentinel import FileSource, get_incident, list_incidents

FIXTURE = Path(__file__).parent / "fixtures" / "incidents.json"


@pytest.fixture
def source():
    return FileSource(FIXTURE)


def evidence(source, number):
    return collect(get_incident(source, number))


def test_every_saved_incident_loads(source):
    incidents = list_incidents(source, hours=2160)
    assert [i.number for i in incidents] == [16, 15, 14, 13, 12, 11, 10, 9]
    for incident in incidents:
        loaded = get_incident(source, incident.number)
        assert len(loaded.alerts) == len(incident.alert_ids)


def test_password_guessing_names_the_account_and_host(source):
    e = evidence(source, 14)
    assert e.accounts == ["svc-report"] and e.hosts == ["vm-win-lab"]
    assert e.techniques == ["T1110"]


def test_run_command_incident_has_the_cloud_evidence(source):
    e = evidence(source, 12)
    assert e.accounts == ["user1@example.com"]
    assert e.ips == ["203.0.113.1"]
    assert e.azure_resources[0].endswith("/virtualmachines/vm-win-lab")
    assert e.alerts == ["Command run on a VM through Azure"]


def test_repeated_alerts_are_counted(source):
    incident = get_incident(source, 12)
    assert len(incident.alerts) == 4
    assert collect(incident).unique_alerts == 2


def test_service_alert_names_no_account(source):
    """The registry write comes from services.exe, so the person who asked is not in this alert."""
    e = evidence(source, 13)
    assert e.hosts == ["vm-win-lab"] and e.accounts == []


def test_fusion_incident_joins_two_rules(source):
    e = evidence(source, 9)
    assert set(e.alerts) == {"Owner role granted in Azure", "Firewall rule opened to the internet"}
    assert len(e.azure_resources) == 3


def test_lab_incidents_carry_the_automation_tag(source):
    labelled = {i.number for i in list_incidents(source, hours=2160) if "detection-lab" in i.labels}
    assert labelled == {10, 11, 12, 13, 14, 15, 16}


def test_saved_file_holds_nothing_left_to_mask():
    data = json.loads(FIXTURE.read_text())
    redactor = Redactor()
    assert {key: redactor.rows(rows) for key, rows in data.items()} == data


def test_cli_show_on_saved_incident(capsys):
    assert main(["show", "--from-file", str(FIXTURE), "12"]) == 0
    out = capsys.readouterr().out
    assert "2 of 4 alerts repeat" in out
    assert "203.0.113.1" in out


def test_cli_show_json(capsys):
    assert main(["show", "--from-file", str(FIXTURE), "14", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["accounts"] == ["svc-report"] and data["first_seen"].startswith("2026-12-31T09:37")


def test_cli_unknown_incident_exits_2(capsys):
    assert main(["show", "--from-file", str(FIXTURE), "999"]) == 2
    assert "No incident 999" in capsys.readouterr().err


def test_cli_needs_a_workspace(monkeypatch):
    monkeypatch.delenv("TRIAGE_WORKSPACE_ID", raising=False)
    with pytest.raises(SystemExit):
        main(["list"])


def test_export_masks_and_refuses_to_overwrite(tmp_path, capsys):
    out = tmp_path / "sub" / "export.json"
    assert main(["export", "--from-file", str(FIXTURE), str(out), "--hours", "2160"]) == 0
    assert json.loads(out.read_text())["incidents"]
    with pytest.raises(SystemExit):
        main(["export", "--from-file", str(FIXTURE), str(out)])
