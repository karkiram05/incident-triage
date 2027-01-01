from datetime import datetime, timedelta, timezone

import pytest

from incident_triage import context as ctx
from incident_triage.models import Evidence

T = datetime(2026, 12, 31, 9, 37, 8, tzinfo=timezone.utc)


def evidence(hosts=("vm-win-lab",), accounts=("svc-report",)):
    return Evidence(14, "Many failed logins, then a success", "High", T, T, list(accounts), list(hosts),
                    [], [], [], [], [], [])


class Rows:
    def __init__(self, rows):
        self.rows, self.queries = rows, []

    def run(self, query, days):
        self.queries.append(query)
        name = query.split("\n", 1)[0].split(":", 1)[1].split(" ", 1)[0]
        return self.rows.get(name, [])


def test_window_is_centred_on_the_activity_and_never_in_the_future():
    start, end = ctx.window(evidence(), hours=24, now=T + timedelta(hours=2))
    assert start == T - timedelta(hours=12)
    assert end == T + timedelta(hours=2)


def test_window_size_is_bounded():
    with pytest.raises(ValueError):
        ctx.window(evidence(), hours=0)
    with pytest.raises(ValueError):
        ctx.window(evidence(), hours=24 * 8)


@pytest.mark.parametrize("name, value", [
    ("host_events", 'vm" or 1==1 or Computer == "x'),
    ("host_events", "vm-win-lab\n| take 1"),
    ("account_events", 'svc"; drop'),
    ("account_azure", "a@b.c | union SecurityEvent"),
])
def test_values_that_could_change_the_query_are_refused(name, value):
    with pytest.raises(ValueError):
        ctx.query(name, value, T, T)


def test_query_uses_a_verbatim_string_and_the_window():
    q = ctx.query("host_events", "vm-win-lab", T - timedelta(hours=12), T + timedelta(hours=12))
    assert '@"vm-win-lab"' in q
    assert "datetime(2026-12-30T21:37:08Z) .. datetime(2026-12-31T21:37:08Z)" in q


def test_gather_reads_hosts_and_accounts_and_sorts_the_timeline():
    rows = Rows({
        "received": [{"LastEvent": "2026-12-31T10:23:08Z", "LastReceived": "2026-12-31T10:40:00Z", "Events": 1556}],
        "host_notable": [
            {"TimeGenerated": "2026-12-31T09:37:08Z", "EventID": 4624, "Account": "svc-report"},
            {"TimeGenerated": "2026-12-31T09:37:07Z", "EventID": 4720, "Account": "svc-report"},
        ],
        "account_events": [{"Count": 8, "Activity": "4625 - An account failed to log on.", "Computer": "vm-win-lab"}],
    })
    found = ctx.gather(rows, evidence(accounts=["VM-WIN-LAB\\svc-report"]), now=T + timedelta(hours=2))
    assert [r["What"] for r in found.timeline] == ["account created", "logon"]
    assert found.account_events["VM-WIN-LAB\\svc-report"][0]["Count"] == 8
    assert any('=~ @"svc-report"' in q for q in rows.queries), "Windows logs name accounts without the domain"


def test_computer_accounts_are_skipped_with_a_reason():
    found = ctx.gather(Rows({}), evidence(accounts=["WORKGROUP\\vm-win-lab$"]), now=T + timedelta(hours=2))
    assert found.account_events == {}
    assert "computer account" in found.skipped[0]


def test_cloud_accounts_go_to_the_activity_log():
    rows = Rows({"account_azure": [{"Count": 4, "OperationNameValue": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
                                    "ActivityStatusValue": "Start"}]})
    found = ctx.gather(rows, evidence(hosts=[], accounts=["user1@example.com"]), now=T + timedelta(hours=2))
    assert found.azure["user1@example.com"][0]["Count"] == 4


def test_silence_after_the_last_event_is_called_unknown():
    found = ctx.Context(T - timedelta(hours=12), T + timedelta(hours=12),
                        received=[ctx.Received("vm-win-lab", T + timedelta(minutes=46), None, 1556)])
    [note] = ctx.gaps(found)
    assert "after 2026-12-31 10:23 UTC" in note and "unknown, not as quiet" in note


def test_a_computer_that_sent_nothing_is_flagged():
    found = ctx.Context(T, T + timedelta(hours=1), received=[ctx.Received("vm-win-lab", None, None, 0)])
    assert "No events at all" in ctx.gaps(found)[0]


@pytest.mark.parametrize("command, shown", [
    ('net  user /add "T1136.001_Admin" "T1136_pass"', 'net  user /add "T1136.001_Admin" <password hidden>'),
    ("net user svc-report S3cret! /add", "net user svc-report <password hidden> /add"),
    ('net1 user /del "T1136.001_Admin" >nul 2>&1', 'net1 user /del "T1136.001_Admin" >nul 2>&1'),
    ("net localgroup administrators x /add", "net localgroup administrators x /add"),
])
def test_passwords_typed_into_net_user_are_hidden(command, shown):
    assert ctx.hide_passwords(command) == shown
