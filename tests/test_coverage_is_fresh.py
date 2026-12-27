import importlib.util
import json
import yaml
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_coverage_matches_generated():
    build_coverage = _load_script("build_coverage.py")
    generated = build_coverage.build_coverage(ROOT / "rules")
    committed = json.loads((ROOT / "reports" / "coverage.json").read_text(encoding="utf-8"))
    assert committed == json.loads(json.dumps(generated, sort_keys=True))
    assert committed["rule_count"] == len(list((ROOT / "rules").rglob("*.yml")))
    assert len(committed["rule_techniques"]) == committed["rule_count"]
    assert committed["techniques_covered"] == len(committed["by_technique"])


def test_committed_coverage_markdown_matches_generated():
    build_coverage = _load_script("build_coverage.py")
    generated = build_coverage.build_coverage(ROOT / "rules")
    expected = build_coverage.render_markdown(generated)
    assert (ROOT / "reports" / "coverage.md").read_text(encoding="utf-8") == expected


def test_build_metrics_renders_and_is_deterministic(tmp_path):
    build_metrics = _load_script("build_metrics.py")
    out = tmp_path / "metrics.md"
    rc = build_metrics.main(["--out", str(out)])
    assert rc == 0
    text = out.read_text(encoding="utf-8")
    assert text == (ROOT / "reports" / "metrics.md").read_text(encoding="utf-8")


def test_atomic_mapping_is_valid():
    data = yaml.safe_load((ROOT / "atomic" / "mapping.yaml").read_text(encoding="utf-8"))
    mappings = data["mappings"]
    assert len(mappings) >= 20
    seen_rules = set()
    for entry in mappings:
        rule_path = ROOT / entry["rule"]
        assert rule_path.is_file(), f"missing rule {entry['rule']}"
        assert entry["rule"] not in seen_rules, f"duplicate mapping for {entry['rule']}"
        seen_rules.add(entry["rule"])
        rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        technique = entry["attack_technique"].lower()
        assert f"attack.{technique}" in [str(t) for t in rule["tags"]], (
            f"{entry['rule']} is not tagged attack.{technique}"
        )
        assert entry["atomic_tests"], f"{entry['rule']}: no atomic tests"
        for test in entry["atomic_tests"]:
            assert test["id"] and test["name"]
        assert entry["expected_logsource"] and entry["expected_evidence"]
