"""Tests on the real 24 hours around incidents 12 to 21, saved with `triage export --context` on 1 January 2027."""
from pathlib import Path

import pytest

from incident_triage import context as ctx
from incident_triage.cli import main
from incident_triage.evidence import collect
from incident_triage.sentinel import FileSource, get_incident

FIXTURE = Path(__file__).parent / "fixtures" / "incidents-context.json"


@pytest.fixture
def source():
    return FileSource(FIXTURE)


def context_of(source, number):
    incident = get_incident(source, number)
    evidence = collect(incident)
    return evidence, ctx.gather(source, evidence)


def test_rule_1_now_hands_over_the_hash_and_command(source):
    evidence = collect(get_incident(source, 19))
    assert evidence.file_hashes == ["38f4384643b3fa0de714d2367b712c2e0fa1c89e2cfd131ae6b831ad962b1033"]
    assert evidence.processes[0].startswith("powershell.exe  -e  ")


def test_rule_9_now_hands_over_the_service_command(source):
    evidence = collect(get_incident(source, 20))
    assert evidence.processes == [r"C:\Windows\System32\cmd.exe /c echo lab > C:\Windows\Temp\labupdater.txt"]


def test_one_incident_shows_the_whole_attack(source):
    _, found = context_of(source, 14)
    seen = {(r["What"], r["Account"]) for r in found.timeline}
    assert ("account created", "svc-report") in seen
    assert ("failed logon", "svc-report") in seen
    assert ("account created", "T1136.001_Admin") in seen
    assert ("added to a local group", "Administrators") in seen
    commands = " ".join(r.get("CommandLine") or "" for r in found.processes)
    assert "RunCommandExtension.exe" in commands, "the way the commands arrived is visible on the computer"
    assert "sc.exe\" create LabUpdater" in commands


def test_failed_logons_are_counted(source):
    _, found = context_of(source, 14)
    failed = [r for r in found.timeline if r["What"] == "failed logon" and r["Account"] == "svc-report"]
    assert len(failed) == 8
    assert {str(r["LogonType"]) for r in failed} == {"3"}


def test_service_logons_are_left_out(source):
    _, found = context_of(source, 14)
    assert not {r["Account"] for r in found.timeline} & {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1"}


def test_the_computer_going_silent_is_flagged(source):
    _, found = context_of(source, 14)
    [note] = ctx.gaps(found)
    assert "No events from vm-win-lab after 2026-12-31 10:23 UTC" in note


def test_events_from_before_a_shutdown_arrive_after_the_restart(source):
    _, found = context_of(source, 14)
    [received] = found.received
    assert received.last_event.isoformat().startswith("2026-12-31T10:23")
    assert received.last_received.isoformat().startswith("2027-01-01")


def test_no_password_survives_in_saved_context():
    text = FIXTURE.read_text()
    assert "T1136_pass" not in text
    assert "<password hidden>" in text


def test_cloud_account_context_comes_from_the_activity_log(source):
    _, found = context_of(source, 18)
    operations = {r["OperationNameValue"].lower() for r in found.azure["user1@example.com"]}
    assert "microsoft.compute/virtualmachines/runcommand/action" in operations


def test_cli_context_output(capsys):
    assert main(["context", "--from-file", str(FIXTURE), "14"]) == 0
    out = capsys.readouterr().out
    assert "Treat anything after that as unknown, not as quiet." in out
    assert "<password hidden>" in out and "T1136_pass" not in out
