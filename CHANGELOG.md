# Changelog

## 31 December 2026, days 1 and 2
- `triage list` and `triage show`: read incidents and alerts from a Sentinel workspace and pull out accounts, hosts, IPs, file hashes, Azure resources, processes, techniques and times.
- Repeated alerts are counted and de-duplicated.
- `triage export` saves masked incidents for tests; `--mask` hides personal details in output.
- 8 real incidents and 18 alerts from the lab saved as test data; 39 tests.
- CI: tests on Python 3.11 and 3.13, the CLI run on the saved incidents, a check that they are masked, Bandit, pip-audit and gitleaks.
- [Report](docs/report-day-1-2.md) on what the first version found.
