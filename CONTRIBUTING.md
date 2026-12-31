# Contributing

1. Branch from `main`. Changes reach `main` only through a pull request, and the `checks` workflow must pass.
2. Run `pytest`, `bandit -r incident_triage -q` and `pip-audit -r requirements.txt` before opening it.
3. New test data comes from a real incident: `triage export <file>`, then `python scripts/check_fixtures.py <file>`. Never commit a raw export or hand-edit a fixture to look real.
4. Keep the tool read-only. A change that writes to Azure, or acts on an incident without a person approving it, will not be merged.
