import json
import re
import subprocess
import yaml
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"
FIXTURES_DIR = ROOT / "tests" / "fixtures"

REQUIRED_FIELDS = {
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
}


def rule_paths():
    return sorted(RULES_DIR.rglob("*.yml"))


def test_rule_count_meets_stage_target():
    assert len(rule_paths()) >= 40, "Week 2 target is at least 40 rules"


def test_rules_have_required_metadata():
    rule_ids = set()
    for path in rule_paths():
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert REQUIRED_FIELDS <= data.keys(), f"{path} missing fields"
        assert data["id"] not in rule_ids, f"duplicate id in {path}"
        rule_ids.add(data["id"])
        assert data["level"] in {"low", "medium", "high", "critical"}
        assert any(re.match(r"^attack\.t\d{4}(\.\d{3})?$", str(t)) for t in data["tags"])
        assert "condition" in data["detection"]


def test_every_rule_has_positive_and_negative_fixture():
    rule_stems = {path.stem for path in rule_paths()}
    for path in rule_paths():
        fixture_dir = FIXTURES_DIR / path.stem
        contents = {}
        for name in ("positive.jsonl", "negative.jsonl"):
            fixture = fixture_dir / name
            assert fixture.is_file(), f"missing fixture: {fixture.relative_to(ROOT)}"
            lines = [line for line in fixture.read_text(encoding="utf-8").splitlines() if line.strip()]
            assert lines, f"empty fixture: {fixture.relative_to(ROOT)}"
            for line in lines:
                assert isinstance(json.loads(line), dict)
            contents[name] = lines
        assert contents["positive.jsonl"] != contents["negative.jsonl"], (
            f"positive and negative fixtures are identical: {fixture_dir.relative_to(ROOT)}"
        )
    fixture_dirs = {p.name for p in FIXTURES_DIR.iterdir() if p.is_dir()}
    assert fixture_dirs <= rule_stems, f"orphan fixture dirs: {sorted(fixture_dirs - rule_stems)}"


def test_convert_script_produces_nonempty_three_targets():
    expected = len(rule_paths())
    result = subprocess.run(
        ["bash", "scripts/convert.sh"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    for target in ("splunk", "sentinel", "elastic"):
        files = sorted((ROOT / "build" / target).glob("*"))
        assert len(files) == expected, f"{target}: expected {expected} files, got {len(files)}"
        assert all(f.stat().st_size > 0 for f in files), f"{target}: empty output"
