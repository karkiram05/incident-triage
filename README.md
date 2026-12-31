# incident-triage

[![checks](https://github.com/karkiram05/incident-triage/actions/workflows/checks.yml/badge.svg)](https://github.com/karkiram05/incident-triage/actions/workflows/checks.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Python tool that takes a Microsoft Sentinel incident, gathers the evidence behind it and, step by step, drafts a report for a human to approve. It reads; it never blocks, closes or deletes anything.

It works on the incidents raised by my detection lab, [sentinel-detections](https://github.com/karkiram05/sentinel-detections). The [day 1 and 2 report](docs/report-day-1-2.md) shows what the first version found in eight real incidents.

## The problem

An analyst opening an incident spends the first minutes collecting facts: which account, which computer, which IP address, when it started, whether it happened before. That work is the same every time and easy to get wrong when tired. A tool can collect the facts so the person spends their time deciding.

## What works today

```text
$ triage list --hours 168
   #  Severity  Status    Created                  Alerts  Title
  16  High      New       2026-12-31 10:02:33 UTC       1  New account added to administrators
  15  Medium    New       2026-12-31 10:02:00 UTC       1  Encoded PowerShell command
  14  High      New       2026-12-31 10:01:55 UTC       1  Many failed logins, then a success
  13  Medium    New       2026-12-31 10:01:37 UTC       1  New Windows service installed
  12  Medium    New       2026-12-31 09:46:20 UTC       4  Command run on a VM through Azure involving one user
  ...

$ triage show 12 --mask
Incident 12: Command run on a VM through Azure involving one user (Medium, New)
Activity: 2026-12-31 09:36:55 UTC to 2026-12-31 09:42:00 UTC
Labels:   detection-lab
Note:     2 of 4 alerts repeat another alert's rule, time and entities

Alerts:          Command run on a VM through Azure
Accounts:        user1@example.com
Hosts:           -
IP addresses:    203.0.113.1
File hashes:     -
Azure resources: /subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg-sentinel-lab/providers/microsoft.compute/virtualmachines/vm-win-lab
Processes:       -
ATT&CK:          T1651
```

Both outputs are from the live workspace on 31 December 2026 (`--mask` hides my email, IP address and subscription for this page).

| Command | What it does |
| --- | --- |
| `triage list` | Incidents created in the last `--hours`, newest first |
| `triage show <number>` | The evidence behind one incident: accounts, hosts, IP addresses, file hashes, Azure resources, processes, ATT&CK techniques, and how many alerts repeat |
| `triage export <file>` | Saves incidents and their alerts with emails, public IPs and tenant or subscription IDs masked, so they can be used as test data |
| `--from-file <file>` | Runs `list` or `show` on a saved export instead of Azure |
| `--json`, `--mask` | Machine-readable output; masked output for screenshots |

## How it works

```mermaid
flowchart LR
    S["Sentinel workspace<br/>SecurityIncident, SecurityAlert"] -->|KQL, read only| Q["sentinel.py<br/>latest version of each row"]
    Q --> E["entities.py<br/>resolve $ref, keep known types"]
    E --> V["evidence.py<br/>one list per kind, repeats counted"]
    V --> CLI["triage list / show"]
    Q --> R["redact.py"] --> F["tests/fixtures<br/>masked real incidents"]
    F -.->|--from-file| Q
```

- **Read only.** The tool runs KQL queries and nothing else. The Azure identity it uses needs only **Log Analytics Reader** (or Microsoft Sentinel Reader) on the workspace.
- **No KQL injection.** Values put into a query are checked first: incident numbers must be integers, alert IDs must be GUIDs.
- **Masked test data.** Tests run on real incidents from the lab, saved with `triage export`. CI fails if a saved file still holds an email, a public IP or a subscription ID.

## Roadmap

| Day | Step | State |
| --- | --- | --- |
| 1 | Read incidents and alerts from Sentinel in Python | Done, 31 Dec |
| 2 | Pull out account, computer, IP, file hash and time; save masked incidents for tests | Done, 31 Dec |
| 3 | Look up IPs and hashes in VirusTotal and AbuseIPDB, keys kept out of Git | Next |
| 4 | Query the 24 hours around the alert for the same account and computer | |
| 5 | Score the incident with written rules, a reason for every point | |
| 6 | Write the Markdown report: timeline, evidence, unknowns, next step | |
| 7 | AI summary that sees only the collected evidence, then attack it with a hidden instruction and fix it | |

Done when ten saved incidents, four of them harmless, give the right result in automated tests, and the AI attack works before the fix and fails after it.

## Try it

Needs Python 3.11 or newer.

```bash
pip install -r requirements-dev.txt && pip install -e .
pytest                                                    # 39 tests, no Azure needed
triage list --from-file tests/fixtures/incidents.json --hours 2160
triage show --from-file tests/fixtures/incidents.json 12
```

Against your own workspace, signed in with `az login` or in Azure Cloud Shell:

```bash
export TRIAGE_WORKSPACE_ID=<Log Analytics workspace ID>
triage list
triage show <incident number>
```

Never commit a raw export. `triage export` masks as it saves, and `python scripts/check_fixtures.py <file>` checks a file before it goes into Git.

## Scope

A personal lab tool, not a product. It reads incidents from my own Sentinel workspace; the saved incidents come from test attacks on machines I own.

Built by Ram Karki.
