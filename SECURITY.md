# Security policy

This tool reads security incidents, which hold real names, addresses and attacker-controlled text. If you find a way to make it write to Azure, run code from incident data, leak unmasked data through `--mask` or `triage export`, or inject KQL, please report it privately.

Email Karkiram3207@gmail.com with the steps to reproduce. I aim to reply within a week. Please don't open a public issue for security problems.

## How the tool is kept safe

- It only runs KQL queries. It has no code path that changes an incident, a rule or any Azure resource, and its identity needs only Log Analytics Reader.
- Values put into a query are validated first: incident numbers must be integers, alert IDs must be GUIDs.
- Entity data is parsed with limits: at most 500 entities per alert, `$ref` loops are cut.
- `triage export` masks emails, public IPs and tenant and subscription IDs, including accounts split into name and domain. CI fails if a saved file under `tests/fixtures` still holds one.
- CI runs the tests, Bandit, pip-audit and a gitleaks secrets scan. Actions are pinned to commit SHAs and the workflow can only read the repository.
