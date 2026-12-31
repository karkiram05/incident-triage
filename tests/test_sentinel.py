import json

import pytest

from incident_triage.sentinel import ALERTS_QUERY, get_alerts, get_incident, list_incidents, _time

A1 = "11111111-1111-1111-1111-111111111111"
A2 = "22222222-2222-2222-2222-222222222222"


class FakeSource:
    def __init__(self, incidents, alerts):
        self.incidents, self.alerts, self.queries = incidents, alerts, []

    def run(self, query, days):
        self.queries.append(query)
        if query.lstrip().startswith("SecurityIncident"):
            return self.incidents
        return self.alerts


INCIDENT = {
    "IncidentNumber": 7, "Title": "New account added to administrators", "Severity": "High", "Status": "New",
    "CreatedTime": "2026-12-31T10:05:00.1234567Z", "FirstActivityTime": "2026-12-31T09:42:00Z",
    "LastActivityTime": "2026-12-31T09:42:00Z", "Labels": '[{"labelName":"detection-lab","labelType":"User"}]',
    "AlertIds": json.dumps([A1, A2]), "IncidentUrl": "https://portal.azure.com/#incident",
}
ALERTS = [
    {"SystemAlertId": A2, "AlertName": "Second", "AlertSeverity": "High", "StartTime": "2026-12-31T09:43:00Z",
     "EndTime": "2026-12-31T09:43:00Z", "Tactics": "Persistence, PrivilegeEscalation", "Techniques": '["T1136"]',
     "Entities": '[{"$id":"1","Type":"host","HostName":"vm-win-lab"}]', "RuleId": '["r2"]'},
    {"SystemAlertId": A1, "AlertName": "First", "AlertSeverity": "High", "StartTime": "2026-12-31T09:42:00Z",
     "EndTime": "2026-12-31T09:42:00Z", "Tactics": "Persistence", "Techniques": '["T1136","T1098"]',
     "Entities": '[{"$id":"1","Type":"account","Name":"T1136.001_Admin"}]', "RuleId": "r1"},
]


def test_list_reads_labels_and_alert_ids():
    [incident] = list_incidents(FakeSource([INCIDENT], []), hours=24)
    assert incident.number == 7
    assert incident.labels == ["detection-lab"]
    assert incident.alert_ids == [A1, A2]
    assert incident.created.isoformat() == "2026-12-31T10:05:00.123456+00:00"


def test_get_incident_loads_alerts_in_time_order():
    incident = get_incident(FakeSource([INCIDENT], ALERTS), 7)
    assert [a.name for a in incident.alerts] == ["First", "Second"]
    assert incident.alerts[0].tactics == ["Persistence"]
    assert incident.alerts[1].tactics == ["Persistence", "PrivilegeEscalation"]
    assert incident.alerts[0].rule_id == "r1" and incident.alerts[1].rule_id == "r2"


def test_missing_incident_is_a_clear_error():
    with pytest.raises(LookupError):
        get_incident(FakeSource([], []), 99)


def test_alert_ids_that_are_not_guids_never_reach_the_query():
    source = FakeSource([], [])
    with pytest.raises(ValueError):
        get_alerts(source, [A1, '") | union SecurityEvent | where ("'])
    assert source.queries == []


def test_alert_query_quotes_each_id():
    source = FakeSource([], [])
    get_alerts(source, [A1, A2])
    assert source.queries == [ALERTS_QUERY.format(ids=f'"{A1}", "{A2}"')]


def test_hours_are_bounded():
    with pytest.raises(ValueError):
        list_incidents(FakeSource([], []), hours=0)
    with pytest.raises(ValueError):
        list_incidents(FakeSource([], []), hours=10_000)


@pytest.mark.parametrize("raw, expected", [
    ("2026-12-31T09:42:00Z", "2026-12-31T09:42:00+00:00"),
    ("2026-12-31T09:42:00.3428464Z", "2026-12-31T09:42:00.342846+00:00"),
    ("2026-12-31T09:42:00", "2026-12-31T09:42:00+00:00"),
    (None, None),
])
def test_times_from_log_analytics(raw, expected):
    parsed = _time(raw)
    assert (parsed.isoformat() if parsed else None) == expected
