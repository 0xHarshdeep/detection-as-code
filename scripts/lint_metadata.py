#!/usr/bin/env python3
"""Enforce detection-as-code rule metadata contract."""
from __future__ import annotations

import argparse
import re
import sys
import uuid
from pathlib import Path

import yaml

VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
REQUIRED = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "tags",
    "logsource",
    "detection",
    "level",
    "falsepositives",
)
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$")
TACTIC_RE = re.compile(r"^attack\.(?!t\d)[a-z-]+$")


def validate_rule(path: Path, seen_ids: dict[str, Path]) -> list[str]:
    errors: list[str] = []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{path}: YAML parse error: {exc}"]
    if not isinstance(data, dict):
        return [f"{path}: top level must be a mapping"]

    for key in REQUIRED:
        if key not in data:
            errors.append(f"{path}: missing required field '{key}'")
    if errors:
        return errors

    title = data["title"]
    if not isinstance(title, str) or not title.strip():
        errors.append(f"{path}: title must be a non-empty string")

    rid = str(data["id"])
    if not UUID_RE.match(rid):
        errors.append(f"{path}: id is not a UUID: {rid}")
    elif rid in seen_ids:
        errors.append(f"{path}: duplicate id {rid} (also in {seen_ids[rid]})")
    else:
        seen_ids[rid] = path

    if data["status"] not in {"experimental", "test", "stable", "deprecated", "unsupported"}:
        errors.append(f"{path}: invalid status {data['status']!r}")
    if not isinstance(data["description"], str) or not data["description"].strip():
        errors.append(f"{path}: description must be a non-empty string")
    if not isinstance(data["author"], str) or not data["author"].strip():
        errors.append(f"{path}: author must be a non-empty string")
    if data["date"] is None:
        errors.append(f"{path}: date must be set")

    tags = data["tags"]
    if not isinstance(tags, list) or not tags:
        errors.append(f"{path}: tags must be a non-empty list")
    else:
        attack_tags = [str(t) for t in tags if str(t).startswith("attack.")]
        if not any(TECHNIQUE_RE.match(t) for t in attack_tags):
            errors.append(f"{path}: needs at least one attack.tXXXX[.YYY] tag")
        for tag in attack_tags:
            if not (TECHNIQUE_RE.match(tag) or TACTIC_RE.match(tag)):
                errors.append(f"{path}: malformed attack tag {tag!r}")

    logsource = data["logsource"]
    if not isinstance(logsource, dict) or not logsource:
        errors.append(f"{path}: logsource must be a non-empty mapping")
    else:
        allowed = {"category", "product", "service", "definition", "custom"}
        unknown = set(logsource) - allowed
        if unknown:
            errors.append(f"{path}: unknown logsource keys {sorted(unknown)}")
        if not ({"category", "service"} & set(logsource)):
            errors.append(f"{path}: logsource needs a category or service")

    detection = data["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        errors.append(f"{path}: detection must be a mapping with a condition")
    if data["level"] not in VALID_LEVELS:
        errors.append(f"{path}: invalid level {data['level']!r}")

    fps = data["falsepositives"]
    if not isinstance(fps, list):
        errors.append(f"{path}: falsepositives must be a list (use [] explicitly)")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default="rules")
    args = parser.parse_args(argv)

    root = Path(args.root)
    if not root.exists():
        print(f"ERROR: {root} does not exist", file=sys.stderr)
        return 1

    paths = sorted(root.rglob("*.yml"))
    if not paths:
        print(f"ERROR: no rules found under {root}", file=sys.stderr)
        return 1

    seen_ids: dict[str, Path] = {}
    errors: list[str] = []
    for path in paths:
        errors.extend(validate_rule(path, seen_ids))

    if errors:
        print("\n".join(errors), file=sys.stderr)
        print(f"Metadata lint failed: {len(errors)} error(s) in {len(paths)} rules.", file=sys.stderr)
        return 1
    print(f"Metadata lint passed for {len(paths)} rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
