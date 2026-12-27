import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lint_metadata", ROOT / "scripts" / "lint_metadata.py")
lint_metadata = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lint_metadata)


def write_rule(tmp_path, text):
    path = tmp_path / "rule.yml"
    path.write_text(text, encoding="utf-8")
    return path


VALID = """
title: Test Rule
id: 6a8de1a2-3f2b-4c9e-9a1d-7b5c2e4f8a10
status: experimental
description: Test description
author: test
date: 2026/12/27
tags: [attack.execution, attack.t1059.001]
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\powershell.exe'
  condition: selection
level: high
falsepositives: []
"""


def test_valid_rule_passes(tmp_path):
    path = write_rule(tmp_path, VALID)
    seen = {}
    assert lint_metadata.validate_rule(path, seen) == []


def test_bad_uuid_and_tag_and_level_and_schema_fields(tmp_path):
    bad = VALID.replace("6a8de1a2-3f2b-4c9e-9a1d-7b5c2e4f8a10", "not-a-uuid")
    bad = bad.replace("attack.t1059.001", "attack.t1059.01")
    bad = bad.replace("level: high", "level: severe")
    path = write_rule(tmp_path, bad)
    errors = lint_metadata.validate_rule(path, {})
    assert any("not a UUID" in e for e in errors)
    assert any("malformed attack tag" in e for e in errors)
    assert any("invalid level" in e for e in errors)


def test_duplicate_id_rejected(tmp_path):
    path = write_rule(tmp_path, VALID)
    seen = {"6a8de1a2-3f2b-4c9e-9a1d-7b5c2e4f8a10": path}
    errors = lint_metadata.validate_rule(path, seen)
    assert any("duplicate id" in e for e in errors)


def test_missing_required_field_rejected(tmp_path):
    missing = "\n".join(line for line in VALID.splitlines() if not line.startswith("author:"))
    path = write_rule(tmp_path, missing)
    errors = lint_metadata.validate_rule(path, {})
    assert any("missing required field 'author'" in e for e in errors)
