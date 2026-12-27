import json
import re
import subprocess
import yaml
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"
FIXTURES_DIR = ROOT / "tests" / "fixtures"

# Week 1 has no offline rule evaluator yet (dettest lands in Week 2). These checks
# assert metadata, fixture presence and the converted-artifact contract only.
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


def test_week1_rule_count_is_15():
    assert len(rule_paths()) == 15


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
    for path in rule_paths():
        fixture_dir = FIXTURES_DIR / path.stem
        for name in ("positive.jsonl", "negative.jsonl"):
            fixture = fixture_dir / name
            assert fixture.is_file(), f"missing fixture: {fixture.relative_to(ROOT)}"
            lines = [line for line in fixture.read_text(encoding="utf-8").splitlines() if line.strip()]
            assert lines, f"empty fixture: {fixture.relative_to(ROOT)}"
            for line in lines:
                assert isinstance(json.loads(line), dict)


def test_convert_script_produces_nonempty_three_targets():
    result = subprocess.run(
        ["bash", "scripts/convert.sh"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    for target in ("splunk", "sentinel", "elastic"):
        files = sorted((ROOT / "build" / target).glob("*"))
        assert len(files) == 15, f"{target}: expected 15 files, got {len(files)}"
        assert all(f.stat().st_size > 0 for f in files), f"{target}: empty output"
