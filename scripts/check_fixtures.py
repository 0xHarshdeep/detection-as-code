#!/usr/bin/env python3
"""Fail when a rule has no fixture pair or pos/neg fixtures are identical/empty."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def main(rules_dir: str, fixtures_dir: str) -> int:
    rules = sorted(Path(rules_dir).rglob("*.yml"))
    fixtures = Path(fixtures_dir)
    errors: list[str] = []
    for rule in rules:
        folder = fixtures / rule.stem
        lines: dict[str, list[str]] = {}
        for name in ("positive.jsonl", "negative.jsonl"):
            path = folder / name
            if not path.is_file():
                errors.append(f"MISSING FIXTURE: {rule}: {path}")
                continue
            raw = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            if not raw:
                errors.append(f"EMPTY FIXTURE: {path}")
                continue
            for lineno, line in enumerate(raw, 1):
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    errors.append(f"INVALID JSON: {path}:{lineno}: {exc}")
                    continue
                if not isinstance(event, dict):
                    errors.append(f"NON-OBJECT EVENT: {path}:{lineno}")
            lines[name] = raw
        if len(lines) == 2 and lines["positive.jsonl"] == lines["negative.jsonl"]:
            errors.append(f"IDENTICAL FIXTURES: {folder}")
    known = {rule.stem for rule in rules}
    for folder in sorted(p for p in fixtures.iterdir() if p.is_dir()):
        if folder.name not in known:
            errors.append(f"ORPHAN FIXTURE DIR: {folder}")
    for error in errors:
        print(error)
    print(f"Fixture check: {len(rules)} rules, {len(errors)} problems.")
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: check_fixtures.py <rules_dir> <fixtures_dir>", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
