"""Fail if a saved incident file still holds something `triage export` should have masked."""
import json
import sys
from pathlib import Path

from incident_triage.redact import Redactor


def _mask(redactor, rows):
    if isinstance(rows, dict):
        return {redactor.text(key): redactor.rows(value) for key, value in rows.items()}
    return redactor.rows(rows)


def main(paths: list[str]) -> int:
    bad = 0
    for path in paths:
        data = json.loads(Path(path).read_text())
        redactor = Redactor()
        masked = {key: _mask(redactor, rows) for key, rows in data.items()}
        if masked != data:
            found = len(redactor.emails) + len(redactor.ips) + len(redactor.guids)
            print(f"{path}: {found} value(s) not masked. Re-export it with `triage export`.")
            bad += 1
        else:
            print(f"{path}: clean")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
