import json
from pathlib import Path

import yaml


class UnsupportedFeature(ValueError):
    pass


def load_rule(path):
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise UnsupportedFeature(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise UnsupportedFeature(f"{path}: rule is not a YAML mapping")
    return data


def rule_paths(rules_dir):
    return sorted(Path(rules_dir).rglob("*.yml"))


def load_fixture(path):
    path = Path(path)
    events = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
        if not isinstance(event, dict):
            raise ValueError(f"{path}:{lineno}: event is not a JSON object")
        events.append(event)
    return events
