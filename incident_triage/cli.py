from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from incident_triage import __version__
from incident_triage import context as ctx
from incident_triage.enrich import Cache, enrich
from incident_triage.evidence import collect
from incident_triage.redact import Redactor
from incident_triage.sentinel import (
    ALERTS_QUERY,
    INCIDENTS_QUERY,
    FileSource,
    Recorder,
    SentinelSource,
    get_incident,
    list_incidents,
)


def _source(args):
    if args.from_file:
        return FileSource(args.from_file)
    workspace = args.workspace or os.environ.get("TRIAGE_WORKSPACE_ID")
    if not workspace:
        raise SystemExit("Give --workspace <workspace ID>, set TRIAGE_WORKSPACE_ID, or use --from-file")
    return SentinelSource(workspace)


def _time(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "-"


def cmd_list(args) -> int:
    incidents = list_incidents(_source(args), hours=args.hours)
    if args.json:
        print(json.dumps([{"number": i.number, "title": i.title, "severity": i.severity, "status": i.status,
                           "created": i.created.isoformat() if i.created else None, "alerts": len(i.alert_ids),
                           "labels": i.labels} for i in incidents], indent=2))
        return 0
    if not incidents:
        print(f"No incidents created in the last {args.hours} hours.")
        return 0
    print(f"{'#':>4}  {'Severity':<8}  {'Status':<8}  {'Created':<23}  {'Alerts':>6}  Title")
    for i in incidents:
        print(f"{i.number:>4}  {i.severity:<8}  {i.status:<8}  {_time(i.created):<23}  {len(i.alert_ids):>6}  {i.title}")
    return 0


def cmd_show(args) -> int:
    incident = get_incident(_source(args), args.number, days=args.days)
    evidence = collect(incident)
    if args.json:
        data = evidence.to_dict()
        if args.enrich:
            from dataclasses import asdict
            data["lookups"] = [asdict(x) for x in enrich(evidence, cache=None if args.no_cache else Cache())]
        text = json.dumps(data, indent=2)
        print(Redactor().text(text) if args.mask else text)
        return 0
    lines = [
        f"Incident {evidence.incident}: {evidence.title} ({evidence.severity}, {incident.status})",
        f"Activity: {_time(evidence.first_seen)} to {_time(evidence.last_seen)}",
    ]
    if incident.labels:
        lines.append(f"Labels:   {', '.join(incident.labels)}")
    repeats = len(incident.alerts) - evidence.unique_alerts
    if repeats:
        lines.append(f"Note:     {repeats} of {len(incident.alerts)} alerts repeat another alert's rule, time and entities")
    lines.append("")
    rows = [
        ("Alerts", evidence.alerts),
        ("Accounts", evidence.accounts),
        ("Hosts", evidence.hosts),
        ("IP addresses", evidence.ips),
        ("File hashes", evidence.file_hashes),
        ("Azure resources", evidence.azure_resources),
        ("Processes", evidence.processes),
        ("ATT&CK", evidence.techniques),
    ]
    for label, values in rows:
        lines.append(f"{label + ':':<17}{values[0] if values else '-'}")
        for value in values[1:]:
            lines.append(f"{'':<17}{value}")
    if args.enrich:
        lookups = enrich(evidence, cache=None if args.no_cache else Cache())
        lines += ["", "Lookups:" if lookups else "Lookups:        nothing to look up (no public IP or file hash)"]
        for lookup in lookups:
            lines.append(f"  [{lookup.verdict}] {lookup.provider} {lookup.kind} {lookup.value}")
            lines.append(f"      {lookup.summary}")
    text = "\n".join(lines)
    print(Redactor().text(text) if args.mask else text)
    return 0


def cmd_context(args) -> int:
    source = _source(args)
    incident = get_incident(source, args.number, days=args.days)
    evidence = collect(incident)
    found = ctx.gather(source, evidence, hours=args.hours)
    lines = [f"Incident {evidence.incident}: {evidence.title}",
             f"Window:   {_time(found.start)} to {_time(found.end)} ({args.hours} hours around the activity)", ""]
    for note in ctx.gaps(found):
        lines.append(f"Warning:  {note}")
    for r in found.received:
        lines.append(f"Received: {r.host}: {r.events} events since the window opened, last event {_time(r.last_event)}, "
                     f"last received {_time(r.last_received)}")
    for host, rows in found.host_events.items():
        lines += ["", f"Security log on {host}, by event:"]
        for r in rows[:12]:
            lines.append(f"  {int(r['Count']):>6}  {r['Activity']}")
        if len(rows) > 12:
            lines.append(f"  ... {len(rows) - 12} more event types")
    if found.timeline:
        lines += ["", "Notable events, in order:"]
        for r in found.timeline:
            who = r.get("Account") or ""
            extra = f" from {r['IpAddress']}" if r.get("IpAddress") not in (None, "", "-", "127.0.0.1", "::1") else ""
            logon = f" (type {r['LogonType']})" if r.get("LogonType") not in (None, "") and int(r["EventID"]) in (4624, 4625) else ""
            lines.append(f"  {_time(_dt(r['TimeGenerated']))}  {r['EventID']}  {r['What']}: {who}{logon}{extra}")
    if found.processes:
        lines += ["", "Programs started by a shell:"]
        for r in found.processes:
            command = ctx.hide_passwords(r.get("CommandLine") or r.get("NewProcessName") or "")[:160]
            lines.append(f"  {_time(_dt(r['TimeGenerated']))}  {command}")
    for account, rows in found.account_events.items():
        lines += ["", f"Account {account} in the Security log:"]
        for r in rows or [{"Count": 0, "Activity": "nothing in this window", "Computer": "-"}]:
            lines.append(f"  {int(r['Count']):>6}  {r['Activity']} on {r['Computer']}")
    for account, rows in found.azure.items():
        lines += ["", f"Azure operations by {account}:"]
        for r in rows or [{"Count": 0, "OperationNameValue": "nothing in this window", "ActivityStatusValue": ""}]:
            lines.append(f"  {int(r['Count']):>6}  {r['OperationNameValue'].lower()} {r['ActivityStatusValue']}".rstrip())
    for note in found.skipped:
        lines.append(f"Skipped:  {note}")
    text = "\n".join(lines)
    print(Redactor().text(text) if args.mask else text)
    return 0


def _dt(value):
    from incident_triage.sentinel import _time as parse
    return parse(value)


def cmd_export(args) -> int:
    source = _source(args)
    incidents = source.run(INCIDENTS_QUERY.format(hours=int(args.hours)), days=args.hours // 24 + 1)
    if args.number:
        wanted = set(args.number)
        incidents = [r for r in incidents if int(r["IncidentNumber"]) in wanted]
    alert_ids = sorted({a for r in incidents for a in json.loads(r["AlertIds"] or "[]")})
    alerts = []
    if alert_ids:
        quoted = ", ".join(f'"{a}"' for a in alert_ids)
        alerts = source.run(ALERTS_QUERY.format(ids=quoted), days=args.hours // 24 + 1)
    redactor = Redactor()
    data = {"incidents": redactor.rows(incidents), "alerts": redactor.rows(alerts)}
    if args.context:
        recorder = Recorder(source)
        for row in incidents:
            evidence = collect(get_incident(recorder, int(row["IncidentNumber"]), days=args.hours // 24 + 1))
            ctx.gather(recorder, evidence)
        data["context"] = {redactor.text(key): redactor.rows(rows) for key, rows in recorder.context.items()}
    out = Path(args.out)
    if out.exists() and not args.force:
        raise SystemExit(f"{out} exists. Use --force to replace it.")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2, default=str) + "\n")
    print(f"Saved {len(incidents)} incidents and {len(alerts)} alerts to {out}, with emails, public IPs "
          f"and tenant or subscription IDs masked ({len(redactor.emails)}, {len(redactor.ips)}, {len(redactor.guids)}).")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="triage", description="Collect the evidence behind a Sentinel incident.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--workspace", help="Log Analytics workspace ID (or set TRIAGE_WORKSPACE_ID)")
    common.add_argument("--from-file", help="read saved incidents from a `triage export` file instead of Azure")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", parents=[common], help="incidents created recently")
    p.add_argument("--hours", type=int, default=24)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show", parents=[common], help="the evidence behind one incident")
    p.add_argument("number", type=int)
    p.add_argument("--days", type=int, default=30, help="how far back to look for it")
    p.add_argument("--json", action="store_true")
    p.add_argument("--mask", action="store_true", help="mask emails, public IPs and tenant IDs, for screenshots")
    p.add_argument("--enrich", action="store_true", help="look up public IPs and file hashes (see README for keys)")
    p.add_argument("--no-cache", action="store_true", help="ignore lookups saved in the last 24 hours")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("context", parents=[common], help="what else happened on the same hosts and accounts")
    p.add_argument("number", type=int)
    p.add_argument("--hours", type=int, default=24, help="size of the window around the activity")
    p.add_argument("--days", type=int, default=30, help="how far back to look for the incident")
    p.add_argument("--mask", action="store_true")
    p.set_defaults(func=cmd_context)

    p = sub.add_parser("export", parents=[common], help="save incidents and their alerts, masked, for tests")
    p.add_argument("out")
    p.add_argument("--hours", type=int, default=24)
    p.add_argument("--number", type=int, action="append", help="only this incident; repeat for more")
    p.add_argument("--context", action="store_true", help="also save the 24-hour context of each incident")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_export)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (LookupError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


if __name__ == "__main__":
    sys.exit(main())
