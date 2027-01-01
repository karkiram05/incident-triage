# Days 3 and 4: lookups and the 24 hours around an incident

**1 January 2027.** The tool can now look up an incident's IP addresses and file hashes, and show what else happened on the same computer and accounts in the 24 hours around it. The day 1 and 2 report said there was almost nothing to look up, so Day 3 started in Project 1 by making the rules hand over hashes. Then I ran two test attacks again and used the new commands on the real incidents.

## What was done

| Day | Step | Result |
| --- | --- | --- |
| 3 | Give the lookups something to look up | In [sentinel-detections](https://github.com/karkiram05/sentinel-detections), rule 1 now joins Sysmon's process event to get the program's SHA-256 hash, and maps the process and hash as entities. Rule 9 maps the service's command. Both tested again on 1 January: incidents 19 and 20 |
| 3 | Look up IPs and hashes | `triage show --enrich` asks CIRCL hashlookup (no key), VirusTotal and AbuseIPDB (free keys from environment variables). Only public IP addresses and hashes are sent. Answers are cached for a day outside the repo |
| 4 | The 24 hours around the alert | `triage context` shows, for each computer and account in the incident: how many events the Security log holds, notable events in order, programs started by a shell, the account's activity and its Azure operations, and when the computer last sent a log |
| 3 and 4 | Tests | 88 tests with no network. Lookups use a fake network with answers shaped like each provider's documentation; context tests run on a masked export of the real 24 hours around incidents 12 to 20 |

## Findings

### 1. One incident's context rebuilt the whole attack

Incident 14 is one alert: many failed logins, then a success. `triage context 14` showed the rest of the 31 December attack without opening any other incident:

| Time (UTC) | What the context showed |
| --- | --- |
| 09:37:03 | `RunCommandExtension.exe` starts `powershell -File script40.ps1`: the commands arrived through Azure Run Command |
| 09:37:07 | `svc-report` created, enabled, password reset |
| 09:37:08 | 8 failed network logons (type 3) for `svc-report`, then a successful one |
| 09:39:34 | Scrambled PowerShell, then `whoami /groups`, `net user`, `net localgroup administrators` |
| 09:42:10 | `T1136.001_Admin` created and added to Administrators |
| 09:44:51 | `sc.exe create LabUpdater` |

**Why it matters:** the alert that fires first is rarely the start of the story. The context step is what turns one alert into an incident an analyst can judge. It also shows who asked for the service (through `sc.exe`), which the service alert itself could not.

### 2. Rules decide what can be looked up, and now they hand over a hash

Before Day 3, eight incidents held no file hash. After the rule change, incident 19 (1 January, 16:03 UTC) carries the SHA-256 of `powershell.exe` and its full command line; incident 20 carries the service's command. The hash comes from Sysmon event 1, joined to the Security log's event 4688 on computer and command line within two minutes. Replaying the changed rules over the quiet week before found only the 28 December attack, as before.

### 3. "Unknown" is not "bad"

CIRCL hashlookup, which lists files from software vendors, does not know this build of `powershell.exe`: it answered 404. A file from its list answered with the NSRL source and a trust score of 50. For the analyst the point is the opposite of what a beginner would read: `powershell.exe` is a normal Windows program, and the danger in incident 19 is its command line, not the file. Known-file lists lag behind Windows updates, so the tool says "unknown", never "suspicious", when a hash is missing from them.

### 4. Silence after a shutdown is not quiet

The lab computer was switched off on 31 December at about 10:23 UTC. Its last 26 events, from 10:23:03 to 10:23:08, reached Sentinel only on 1 January, when the computer was switched on again about 30 hours later. `triage context` therefore checks when each computer last sent an event, and warns when the 24-hour window runs past it: "Treat anything after that as unknown, not as quiet." An attacker who turns a machine off delays the evidence in the same way.

### 5. Test attacks leave passwords in the logs

The Atomic test for rule 3 runs `net user /add "T1136.001_Admin" "T1136_pass"`, and Windows stores that whole command line in event 4688. Any report that lists commands would repeat the password. `triage context` and `triage export` now hide a password typed into `net user`.

**What broke on the way:** the first export with context still contained the password twice. The masking worked on plain text but missed it inside JSON, where the quotes are escaped. Masking now walks every value, including JSON stored inside a string, and a test covers it. The same export showed a second bug: context rows were saved by computer and account only, so incidents on the same computer overwrote each other's context. Saved context is now keyed by its time window too. Neither file went into Git.

### 6. Grouping did not stop one repeat

On 31 December every rule was set to group repeated alerts with the same entities into one incident. It worked for rules 1, 2, 3 and 10: incidents 14, 15, 16, 18 and 19 each hold a repeat. For rule 9 it did not: the service created at 16:05:04 on 1 January opened incident 20 at 16:17 and incident 21 at 16:22, with identical entities. I have not found why. Until I do, the triage tool is what catches it: both incidents show the same rule, time and service command.

### 7. What was not tested live

VirusTotal and AbuseIPDB need free API keys, which I have not created yet. Their clients follow the providers' documentation and are tested against answers shaped like the documented examples, but they have not talked to the real services. The only public IP address in these incidents is the Azure Cloud Shell address that ran the Run Command tests, so the first real AbuseIPDB answer will be about a Microsoft address.

## What anyone using these steps needs

| Need | Detail |
| --- | --- |
| Keys for VirusTotal and AbuseIPDB | Free accounts. Put the keys in `VT_API_KEY` and `ABUSEIPDB_API_KEY`, never in a file in the repo. VirusTotal's free key allows 4 lookups a minute, so the tool waits 15 seconds between calls |
| A decision on what may leave the network | Only hashes and public IPs are sent. Some companies forbid even that for internal incidents; then leave the keys unset and use only CIRCL, or none |
| Sysmon with hashing on | Rule 1's hash comes from Sysmon event 1. Without Sysmon, the alert still fires but carries no hash |
| Patience after a cold start | Logs from a computer that was off arrived 13 to 25 minutes late. Run `triage context` again later before closing an incident |

## Next

Day 5 scores the incident with written rules and shows the reason for every point. The context gives it real inputs: an account created and added to Administrators in the same window, commands arriving through Run Command, and a computer that stopped sending logs.
