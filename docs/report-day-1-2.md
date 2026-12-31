# Days 1 and 2: what the first version found in eight real incidents

**31 December 2026.** The tool now reads incidents and alerts from Sentinel and pulls out the evidence behind each one. I ran it against the lab workspace right after a five-step test attack, saved the last week's incidents with personal details masked, and looked at what an analyst would actually get. Four findings change what the next steps need to do.

## What was done

| Day | Roadmap step | Result |
| --- | --- | --- |
| 1 | Alerts to read | Reused the Project 1 workspace instead of a fresh one: it already holds the ten rules, and the full-chain attack run on 31 December gave five new incidents (12 to 16). `triage list` read all eight incidents of the week from the live workspace |
| 1 | Read alerts from Python | `azure-monitor-query` 2.0 with `DefaultAzureCredential`, so it signs in with `az login`, Cloud Shell or a managed identity. Read-only KQL on `SecurityIncident` and `SecurityAlert` |
| 2 | Pull out the facts | Account, host, IP address, file hash, Azure resource, process, technique and first and last time, de-duplicated across an incident's alerts |
| 2 | Test data | `triage export` saved 8 incidents and 18 alerts from the live workspace, masked. 39 tests run on them with no Azure access |

Evidence: [live output for incident 12](live-show-12.png), masked. The saved incidents are in [tests/fixtures/incidents.json](../tests/fixtures/incidents.json).

## What the eight incidents contain

Counted by the tool on the saved incidents (`triage show --from-file`).

| Incident | Rule | Alerts | Repeats | Accounts | Hosts | IPs | Hashes | Azure resources |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 16 | New account added to administrators | 1 | 0 | 1 | 1 | 0 | 0 | 0 |
| 15 | Encoded PowerShell command | 1 | 0 | 1 | 1 | 0 | 0 | 0 |
| 14 | Many failed logins, then a success | 1 | 0 | 1 | 1 | 0 | 0 | 0 |
| 13 | New Windows service installed | 1 | 0 | 0 | 1 | 0 | 0 | 0 |
| 12 | Command run on a VM through Azure | 4 | 2 | 1 | 0 | 1 | 0 | 1 |
| 11 | New account added to administrators | 1 | 0 | 1 | 1 | 0 | 0 | 0 |
| 10 | Many failed logins, then a success | 1 | 0 | 1 | 1 | 0 | 0 | 0 |
| 9 | Sentinel Fusion: Owner role granted and firewall opened | 8 | 4 | 1 | 0 | 0 | 0 | 3 |

## Findings

### 1. The evidence is only as good as the rules' entity mapping

Across eight incidents there is **not one file hash and one IP address**, the one from the Azure Activity log. The Windows rules hand Sentinel a host and at most one account. Incident 13, the new service, has no account at all, because Windows' service manager writes the registry value, not the person who asked for the service. Incident 15 names `WORKGROUP\vm-win-lab$`, the computer's own account, because the test ran as SYSTEM.

**Why it matters:** roadmap step 3 is to look up IPs and hashes in VirusTotal and AbuseIPDB. With today's rules there would be almost nothing to look up. **What it needs:** the rules in Project 1 should map more entities. Sysmon's process events carry SHA-256 hashes and the parent process; event 4624 carries the source IP. The enrichment step also has to join in the process event (4688 for `sc.exe create`) to name who installed the service.

### 2. A third of the alerts are repeats

18 alerts, 6 of them a repeat of another alert with the same rule, time and entities. Every alert from the Activity log came in pairs (incidents 9 and 12). On 31 December one Windows event also alerted twice: the service step opened incident 13 at 10:01 and incident 17 at 10:05.

**Why it matters:** a tool that counts alerts, or scores an incident by how many alerts it has, would score repeats as extra evidence. **What was done:** `triage show` reports how many alerts repeat, and evidence is de-duplicated. In Project 1 every rule now groups alerts with the same entities into one incident. My best explanation is that each rule's five-minute `ingestion_time()` window overlaps when one run starts late, but I have not seen Sentinel's run times to prove it.

### 3. Cloud evidence arrives before computer evidence

The first Run Command call was at 09:36:55 UTC and its alert at 09:46, 9 minutes later. The computer's own events from the same attack were not in the workspace until 09:59, after a cold start, and their alerts came 17 to 25 minutes after each step.

**Why it matters:** step 4 queries the 24 hours around an alert for the same account and computer. Run soon after a cloud alert, that query would find nothing on the computer and could wrongly call it quiet. **What it needs:** the report has to say "no computer events received after <time>" rather than "no activity", using `ingestion_time()`, and the tool should be able to run again later.

### 4. My first masking leaked my student number

The first export masked my email address in `Caller`, but Sentinel also stores a cloud account as separate `Name` and `UPNSuffix` fields. Those held my student number and university domain, and the check I wrote passed the file as clean because it only looked for whole email addresses. I caught it by searching the file for the values themselves before using it.

**What was done:** the masking now treats accounts as structured data, registering each `Name` + `UPNSuffix` pair as an email and masking both parts wherever they appear. The check runs the same logic, a test covers the split case, and CI runs the check on every saved file. The leaked export never went into Git.

## Also worth knowing

- **Sentinel keeps every version of an incident.** `SecurityIncident` gets a new row each time an incident changes, so the queries keep only the newest row per incident (`arg_max`). Without it the same incident appears several times. [Microsoft's table reference](https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityincident).
- **Sentinel's Fusion engine joined two rules once.** Incident 9 on 25 December put rules 7 and 8 together as a multi-stage incident. It did not join the five incidents of 31 December, though they hit the same computer within ten minutes. Correlating by host and time is work the tool has to do itself.
- **The automation tag works as a filter.** Every incident since the tag rule was deployed carries `detection-lab`; incident 9, from before, does not.
- **Attacker text will reach the AI step.** The scrambled PowerShell command line in incident 15 is text the attacker chose. When step 7 adds an AI summary, every command line, account name and file name is a place to hide an instruction. That is the attack the roadmap asks me to show and then stop.

## What anyone using this tool needs

| Need | Detail |
| --- | --- |
| A Sentinel workspace and its ID | Log Analytics workspace > Overview > Workspace ID |
| An Azure sign-in | `az login`, Cloud Shell or a managed identity. **Log Analytics Reader** or **Microsoft Sentinel Reader** on the workspace is enough; do not run it as Owner |
| Python 3.11 or newer | `pip install -e .` |
| Somewhere safe for raw data | `triage show` prints real names and addresses. Use `--mask` for screenshots and `triage export` for anything saved; never commit a raw export |
| Rules that map entities | The tool can only report what the rules give Sentinel. See finding 1 |

## Next

Day 3 looks up IP addresses and hashes, with API keys in environment variables and out of Git. Finding 1 says to first add hash and IP mappings to the Project 1 rules, or there will be little to look up.
