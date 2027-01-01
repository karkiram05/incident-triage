"""What else happened on the same computers and accounts in the hours around an incident."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from incident_triage.sentinel import _time

HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$")
ACCOUNT = re.compile(r"^[A-Za-z0-9 ._@$-]{1,256}$")

NOTABLE = {
    4624: "logon",
    4625: "failed logon",
    4648: "logon with explicit credentials",
    4672: "admin rights at logon",
    4698: "scheduled task created",
    4720: "account created",
    4722: "account enabled",
    4724: "password reset",
    4728: "added to a global group",
    4732: "added to a local group",
    4740: "account locked out",
    1102: "security log cleared",
}

QUERIES = {
    "received": """// triage:received {value}
union SecurityEvent, Event
| where TimeGenerated between (datetime({start}) .. datetime({end}))
| where Computer =~ @"{value}"
| summarize LastEvent = max(TimeGenerated), LastReceived = max(ingestion_time()), Events = count()
""",
    "host_events": """// triage:host_events {value}
SecurityEvent
| where TimeGenerated between (datetime({start}) .. datetime({end}))
| where Computer =~ @"{value}"
| summarize Count = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by EventID, Activity
| order by Count desc
""",
    "host_notable": """// triage:host_notable {value}
SecurityEvent
| where TimeGenerated between (datetime({start}) .. datetime({end}))
| where Computer =~ @"{value}"
| where EventID in ({ids})
| extend Account = iff(isnotempty(TargetUserName) and TargetUserName != "-", TargetUserName, SubjectUserName)
| where not(EventID in (4624, 4648, 4672) and (Account endswith "$" or Account in~ ("SYSTEM", "LOCAL SERVICE",
    "NETWORK SERVICE", "ANONYMOUS LOGON") or Account matches regex @"^(DWM|UMFD)-\\d+$"))
| project TimeGenerated, EventID, Account, By = SubjectUserName, IpAddress, LogonType
| order by TimeGenerated asc
| take 200
""",
    "host_processes": """// triage:host_processes {value}
SecurityEvent
| where TimeGenerated between (datetime({start}) .. datetime({end}))
| where Computer =~ @"{value}" and EventID == 4688
| where ParentProcessName has_any (@"\\powershell.exe", @"\\pwsh.exe", @"\\cmd.exe", @"\\wscript.exe", @"\\cscript.exe", @"\\mshta.exe")
| where not(NewProcessName endswith @"\\conhost.exe")
| project TimeGenerated, Account, ParentProcessName, NewProcessName, CommandLine
| order by TimeGenerated asc
| take 100
""",
    "account_events": """// triage:account_events {value}
SecurityEvent
| where TimeGenerated between (datetime({start}) .. datetime({end}))
| where TargetUserName =~ @"{value}" or SubjectUserName =~ @"{value}"
| summarize Count = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by Computer, EventID, Activity
| order by First asc
""",
    "account_azure": """// triage:account_azure {value}
AzureActivity
| where TimeGenerated between (datetime({start}) .. datetime({end}))
| where Caller =~ @"{value}"
| where ActivityStatusValue in~ ("Start", "Success", "Failure", "Failed")
| summarize Count = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
    by OperationNameValue, ActivityStatusValue, ResourceGroup
| order by First asc
""",
}


@dataclass
class Received:
    host: str
    last_event: datetime | None
    last_received: datetime | None
    events: int


@dataclass
class Context:
    start: datetime
    end: datetime
    received: list[Received] = field(default_factory=list)
    host_events: dict[str, list[dict]] = field(default_factory=dict)
    timeline: list[dict] = field(default_factory=list)
    processes: list[dict] = field(default_factory=list)
    account_events: dict[str, list[dict]] = field(default_factory=dict)
    azure: dict[str, list[dict]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)


def window(evidence, hours: int = 24, now: datetime | None = None) -> tuple[datetime, datetime]:
    if not 1 <= hours <= 24 * 7:
        raise ValueError("hours must be between 1 and 168")
    if not evidence.first_seen:
        raise ValueError("the incident has no activity time")
    half = timedelta(hours=hours / 2)
    now = now or datetime.now(timezone.utc)
    start = evidence.first_seen - half
    end = min((evidence.last_seen or evidence.first_seen) + half, now)
    return start, end


def query(name: str, value: str, start: datetime, end: datetime) -> str:
    check = HOST if name.startswith(("host", "received")) else ACCOUNT
    if not check.match(value):
        raise ValueError(f"refusing to put {value!r} into a query")
    return QUERIES[name].format(value=value, start=_iso(start), end=_iso(end),
                                ids=", ".join(str(i) for i in NOTABLE))


NET_USER_PASSWORD = re.compile(
    r'(?i)(\bnet1?(?:\.exe)?"?\s+user\s+(?:/add\s+)?(?:"[^"]+"|[^\s"/]+)\s+)(?![/>&|])("[^"]*"|\S+)')


def hide_passwords(command: str) -> str:
    """`net user name password` puts the password into the process log. Keep it out of reports."""
    return NET_USER_PASSWORD.sub(lambda m: m.group(1) + "<password hidden>", command)


def short_account(value: str) -> str:
    """Windows logs name the account without its domain: VM-WIN-LAB\\svc-report is svc-report."""
    return value.split("\\")[-1]


def gather(source, evidence, hours: int = 24, now: datetime | None = None) -> Context:
    start, end = window(evidence, hours, now)
    days = max(1, (datetime.now(timezone.utc) - start).days + 1)
    context = Context(start, end)

    def run(name, value):
        try:
            return source.run(query(name, value, start, end), days=days)
        except ValueError as exc:
            context.skipped.append(str(exc))
            return []

    for host in evidence.hosts:
        for row in run("received", host):
            context.received.append(Received(host, _time(row.get("LastEvent")), _time(row.get("LastReceived")),
                                             int(row.get("Events") or 0)))
        context.host_events[host] = run("host_events", host)
        for row in run("host_notable", host):
            context.timeline.append({**row, "Computer": host, "What": NOTABLE.get(int(row["EventID"]), "")})
        context.processes += [{**r, "Computer": host} for r in run("host_processes", host)]

    for account in evidence.accounts:
        if "@" in account:
            context.azure[account] = run("account_azure", account)
        else:
            name = short_account(account)
            if name.endswith("$"):
                context.skipped.append(f"{account} is a computer account; its activity is the computer's own")
                continue
            context.account_events[account] = run("account_events", name)

    context.timeline.sort(key=lambda r: str(r.get("TimeGenerated")))
    return context


def gaps(context: Context) -> list[str]:
    """Plain warnings an analyst must read before calling a computer quiet."""
    notes = []
    for r in context.received:
        if r.events == 0 or r.last_event is None:
            notes.append(f"No events at all from {r.host} since {_fmt(context.start)}. Check the agent before trusting this.")
        elif r.last_event < context.end - timedelta(minutes=30):
            notes.append(f"No events from {r.host} after {_fmt(r.last_event)}; the window runs to {_fmt(context.end)}. "
                         "Treat anything after that as unknown, not as quiet.")
    return notes


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "-"
