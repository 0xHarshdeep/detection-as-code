import json
import subprocess
import sys
from pathlib import Path

import pytest

from dettest.loader import UnsupportedFeature, load_fixture
from dettest.matcher import match_event

ROOT = Path(__file__).resolve().parents[1]


def rule(detection):
    return {"detection": detection}


def test_modifiers_and_lists():
    r = rule({"sel": {"Image|endswith": ["\\cmd.exe", "\\powershell.exe"]}, "condition": "sel"})
    assert match_event(r, {"Image": "C:\\Windows\\System32\\cmd.exe"})
    assert not match_event(r, {"Image": "C:\\Windows\\System32\\cmdx.exe"})
    r = rule({"sel": {"CommandLine|contains": "-enc "}, "condition": "sel"})
    assert match_event(r, {"CommandLine": "pwsh -ENC abc"})
    r = rule({"sel": {"Name|startswith": "svc"}, "condition": "sel"})
    assert match_event(r, {"Name": "SvcHost"})
    assert not match_event(r, {"Name": "xsvc"})


def test_wildcards_and_all_modifier():
    r = rule({"sel": {"Cmd|contains|all": ["alpha", "beta"]}, "condition": "sel"})
    assert match_event(r, {"Cmd": "beta alpha"})
    assert not match_event(r, {"Cmd": "alpha only"})
    r = rule({"sel": {"Path": "C:\\Temp\\*.exe"}, "condition": "sel"})
    assert match_event(r, {"Path": "C:\\Temp\\drop.exe"})
    assert not match_event(r, {"Path": "C:\\Windows\\drop.exe"})


def test_boolean_condition_and_filters():
    r = rule(
        {
            "selection": {"Image|endswith": "\\powershell.exe"},
            "flag": {"CommandLine|contains": "-enc"},
            "filter": {"User": "SYSTEM"},
            "condition": "selection and flag and not filter",
        }
    )
    assert match_event(r, {"Image": "x\\powershell.exe", "CommandLine": "-enc a", "User": "alice"})
    assert not match_event(r, {"Image": "x\\powershell.exe", "CommandLine": "-enc a", "User": "SYSTEM"})
    assert not match_event(r, {"Image": "x\\powershell.exe", "CommandLine": "ok", "User": "alice"})


def test_condition_precedence():
    r = rule({"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3}, "condition": "a or b and c"})
    assert match_event(r, {"x": 1})
    assert not match_event(r, {"y": 2})
    assert match_event(r, {"y": 2, "z": 3})


def test_numbers_bools_and_nested_fields():
    r = rule({"sel": {"EventID": 4625, "Signed": False}, "condition": "sel"})
    assert match_event(r, {"EventID": "4625", "Signed": "false"})
    assert not match_event(r, {"EventID": 4624, "Signed": False})
    r = rule({"sel": {"userIdentity.type": "Root"}, "condition": "sel"})
    assert match_event(r, {"userIdentity": {"type": "Root"}})
    assert not match_event(r, {"userIdentity": {"type": "IAMUser"}})


def test_nested_selection_lists():
    r = rule({"sel": [{"Image|endswith": "\\a.exe"}, {"Image|endswith": "\\b.exe"}], "condition": "sel"})
    assert match_event(r, {"Image": "C:\\b.exe"})
    assert not match_event(r, {"Image": "C:\\c.exe"})


def test_unsupported_features_raise():
    r = rule({"sel": {"CommandLine|cidr": "10.0.0.0/8"}, "condition": "sel"})
    with pytest.raises(UnsupportedFeature):
        match_event(r, {"CommandLine": "10.0.0.1"})
    r = rule({"sel": {"x": 1}, "condition": "sel | count() > 3"})
    with pytest.raises(UnsupportedFeature):
        match_event(r, {"x": 1})
    r = rule({"sel": {"x": 1}, "condition": "missing"})
    with pytest.raises(UnsupportedFeature):
        match_event(r, {"x": 1})
    r = rule({"sel": {"x": 1}, "condition": "sel", "timeframe": "5m"})
    with pytest.raises(UnsupportedFeature):
        match_event(r, {"x": 1})


def test_fixtures_reject_non_object_events(tmp_path):
    bad = tmp_path / "positive.jsonl"
    bad.write_text("[1, 2]\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_fixture(bad)


def test_cli_passes_on_repo_and_fails_on_missing_fixture(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "dettest", str(ROOT / "rules"), str(ROOT / "tests" / "fixtures"), "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert payload["passed"] is True
    assert payload["rules"] == len(list((ROOT / "rules").rglob("*.yml")))

    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "orphan.yml").write_text((ROOT / "rules/windows/security/sec_log_cleared.yml").read_text(encoding="utf-8"), encoding="utf-8")
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    result = subprocess.run(
        [sys.executable, "-m", "dettest", str(rules), str(fixtures)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "MISSING FIXTURE" in result.stdout
    assert "orphan.yml" in result.stdout
    assert "/fixtures/orphan/positive.jsonl" in result.stdout


def test_regex_comparison_and_case_modifiers():
    r = rule({"sel": {"query|re": r"^[a-z0-9]{20,}\."}, "condition": "sel"})
    assert match_event(r, {"query": "abcdefghij0123456789.evil.example"})
    assert not match_event(r, {"query": "www.example.com"})
    r = rule({"sel": {"query|re|i": r"^TUNNEL"}, "condition": "sel"})
    assert match_event(r, {"query": "tunnel.evil.example"})
    r = rule({"sel": {"orig_bytes|gt": 1000}, "condition": "sel"})
    assert match_event(r, {"orig_bytes": 1400})
    assert not match_event(r, {"orig_bytes": 64})
    assert not match_event(r, {"orig_bytes": "n/a"})
    r = rule({"sel": {"len|gte": 10}, "condition": "sel"})
    assert match_event(r, {"len": 10})
    assert not match_event(r, {"len": 9})
