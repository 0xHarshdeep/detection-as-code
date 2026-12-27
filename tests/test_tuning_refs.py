import re
import subprocess
import yaml
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TUNING = ROOT / "tuning" / "false-positives.yaml"


def load_entries():
    return yaml.safe_load(TUNING.read_text(encoding="utf-8"))["entries"]


def test_tuning_log_has_five_entries():
    assert len(load_entries()) >= 5


def test_every_entry_references_existing_rule_and_fixture():
    for entry in load_entries():
        rule_path = ROOT / entry["rule_file"]
        assert rule_path.is_file(), f"{entry['id']}: missing rule file {entry['rule_file']}"
        rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        assert rule["id"] == entry["rule_id"], f"{entry['id']}: rule_id mismatch"
        fixture = ROOT / entry["negative_fixture_added"]
        assert fixture.is_file(), f"{entry['id']}: missing negative fixture {fixture}"
        assert fixture.read_text(encoding="utf-8").strip(), f"{entry['id']}: empty fixture"
        change = str(entry["change"])
        if change.startswith("commit "):
            ref = change.split()[1]
            result = subprocess.run(
                ["git", "cat-file", "-e", f"{ref}^{{commit}}"], cwd=ROOT, capture_output=True
            )
            assert result.returncode == 0, f"{entry['id']}: commit {ref} does not exist"
        else:
            assert change.startswith("none"), f"{entry['id']}: change must name a commit or none"
            assert entry["status"] in {"accepted-risk", "open"}, f"{entry['id']}: needs a status reason"


def test_tuning_yaml_mentions_only_real_rule_files():
    for entry in load_entries():
        assert re.match(r"rules/.+\.yml$", entry["rule_file"]), entry["rule_file"]
