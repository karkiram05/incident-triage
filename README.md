# incident-triage

[![checks](https://github.com/karkiram05/incident-triage/actions/workflows/checks.yml/badge.svg)](https://github.com/karkiram05/incident-triage/actions/workflows/checks.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Python tool that takes a Microsoft Sentinel incident, gathers the evidence behind it and, step by step, drafts a report for a human to approve. It reads; it never blocks, closes or deletes anything.

It works on the incidents raised by my detection lab, [sentinel-detections](https://github.com/karkiram05/sentinel-detections). The [day 1 and 2 report](docs/report-day-1-2.md) shows what the first version found in eight real incidents, and the [day 3 and 4 report](docs/report-day-3-4.md) what lookups and context added.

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
| `triage show <number> --enrich` | Adds lookups of public IPs and file hashes in CIRCL hashlookup, VirusTotal and AbuseIPDB |
| `triage context <number>` | The 24 hours around the incident on the same computers and accounts: what the Security log holds, notable events in order, programs started by a shell, the accounts' activity and Azure operations, and a warning when the computer stopped sending logs |
| `triage export <file>` | Saves incidents and their alerts with emails, public IPs and tenant or subscription IDs masked, so they can be used as test data. `--context` saves each incident's 24-hour context too |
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
- **Only the value leaves.** Lookups send an IP address or a hash, never a file, a command line or an account name. Private, local and reserved addresses are never sent. Keys come from `VT_API_KEY` and `ABUSEIPDB_API_KEY` and are never printed; results are cached for a day in `~/.cache/incident-triage`, outside the repo, so a rerun spends no quota.
- **Silence is not innocence.** `triage context` checks when each computer last sent a log and says so when the window runs past it.
- **Passwords stay out of reports.** A password typed into `net user` ends up in the process log; `triage context` hides it.
- **Masked test data.** Tests run on real incidents from the lab, saved with `triage export`. CI fails if a saved file still holds an email, a public IP or a subscription ID.

## Roadmap

| Day | Step | State |
| --- | --- | --- |
| 1 | Read incidents and alerts from Sentinel in Python | Done, 31 Dec |
| 2 | Pull out account, computer, IP, file hash and time; save masked incidents for tests | Done, 31 Dec |
| 3 | Map hashes in the Project 1 rules, then look up IPs and hashes in CIRCL, VirusTotal and AbuseIPDB, keys kept out of Git | Done, 1 Jan |
| 4 | Query the 24 hours around the alert for the same account and computer | Done, 1 Jan |
| 5 | Score the incident with written rules, a reason for every point | |
| 6 | Write the Markdown report: timeline, evidence, unknowns, next step | |
| 7 | AI summary that sees only the collected evidence, then attack it with a hidden instruction and fix it | |

Done when ten saved incidents, four of them harmless, give the right result in automated tests, and the AI attack works before the fix and fails after it.

## Try it

Needs Python 3.11 or newer.

```bash
pip install -r requirements-dev.txt && pip install -e .
pytest                                                    # all tests, no Azure or network needed
triage list --from-file tests/fixtures/incidents.json --hours 2160
triage show --from-file tests/fixtures/incidents.json 12
```

Against your own workspace, signed in with `az login` or in Azure Cloud Shell:

```bash
export TRIAGE_WORKSPACE_ID=<Log Analytics workspace ID>
triage list
triage show <incident number>
```

For lookups, create free accounts at [VirusTotal](https://www.virustotal.com/gui/join-us) and [AbuseIPDB](https://www.abuseipdb.com/register) and put the keys in the environment, not in a file in the repo:

```bash
export VT_API_KEY=...            # free: 4 lookups a minute, 500 a day
export ABUSEIPDB_API_KEY=...     # free: 1,000 checks a day
triage show <incident number> --enrich
triage context <incident number>
```

CIRCL hashlookup needs no key. Without keys, the other two are listed as skipped.

Never commit a raw export. `triage export` masks as it saves, and `python scripts/check_fixtures.py <file>` checks a file before it goes into Git.

## Scope

A personal lab tool, not a product. It reads incidents from my own Sentinel workspace; the saved incidents come from test attacks on machines I own.

Built by Ram Karki.
