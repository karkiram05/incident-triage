# Changelog

## 1 January 2027, days 3 and 4
- `triage show --enrich`: looks up public IPs and file hashes in CIRCL hashlookup (no key), VirusTotal and AbuseIPDB (keys from environment variables). Private and reserved addresses are never sent; only the value leaves. Results cached for a day outside the repo; VirusTotal calls spaced 15 seconds apart for the free quota.
- `triage context`: the 24 hours around an incident on the same computers and accounts, with a warning when a computer stopped sending logs inside the window.
- Passwords typed into `net user` are hidden in output and exports, including inside JSON.
- `triage export --context` saves each incident's context, keyed by its window.
- New test data: the real 24 hours around incidents 12 to 21, masked. 88 tests.
- [Report](docs/report-day-3-4.md) on what lookups and context showed.

## 31 December 2026, days 1 and 2
- `triage list` and `triage show`: read incidents and alerts from a Sentinel workspace and pull out accounts, hosts, IPs, file hashes, Azure resources, processes, techniques and times.
- Repeated alerts are counted and de-duplicated.
- `triage export` saves masked incidents for tests; `--mask` hides personal details in output.
- 8 real incidents and 18 alerts from the lab saved as test data; 39 tests.
- CI: tests on Python 3.11 and 3.13, the CLI run on the saved incidents, a check that they are masked, Bandit, pip-audit and gitleaks.
- [Report](docs/report-day-1-2.md) on what the first version found.
