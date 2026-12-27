#!/usr/bin/env python3
"""Generate the MITRE ATT&CK coverage map from rule tags.

Detection logic and output are deterministic: no timestamps are written, lists are
sorted, and the bundled technique map is pinned to the ATT&CK version it was built from.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
TACTIC_TAG_RE = re.compile(r"^attack\.([a-z][a-z-]*)$")


def load_techniques(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data


def technique_ids(tags: list) -> list[str]:
    found = []
    for tag in tags or []:
        match = TECHNIQUE_RE.match(str(tag))
        if match:
            found.append(match.group(1).upper())
    return sorted(set(found))


def log_source(logsource: dict) -> str:
    product = str(logsource.get("product", "unknown"))
    kind = logsource.get("category") or logsource.get("service") or "unknown"
    return f"{product}:{kind}"


def build_coverage(rules_dir, techniques_path=None, scope_path=None) -> dict:
    rules_dir = Path(rules_dir)
    techniques_path = Path(techniques_path or SCRIPT_DIR / "attack_techniques.json")
    scope_path = Path(scope_path or ROOT / "coverage" / "scope.yaml")
    bundle = load_techniques(techniques_path)
    techniques = bundle["techniques"]

    rule_techniques: dict[str, list[str]] = {}
    rule_meta: dict[str, dict] = {}
    logsource_counts: Counter = Counter()

    for path in sorted(rules_dir.rglob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        rel = path.relative_to(rules_dir).as_posix()
        tids = technique_ids(data.get("tags", []))
        unknown = [tid for tid in tids if tid not in techniques]
        if unknown:
            raise ValueError(
                f"{path}: technique(s) not in {techniques_path.name}: {', '.join(unknown)}"
            )
        if not tids:
            raise ValueError(f"{path}: no attack.tXXXX[.YYY] tag found")
        rule_techniques[rel] = tids
        rule_meta[rel] = {
            "id": str(data["id"]),
            "logsource": log_source(data.get("logsource", {})),
            "severity": str(data.get("level", "unknown")),
        }
        logsource_counts[rule_meta[rel]["logsource"]] += 1

    by_technique: dict[str, dict] = {}
    for rel, tids in rule_techniques.items():
        meta = rule_meta[rel]
        for tid in tids:
            entry = by_technique.setdefault(
                tid,
                {
                    "technique_id": tid,
                    "technique_name": techniques[tid]["name"],
                    "tactics": list(techniques[tid]["tactics"]),
                    "tactic": techniques[tid]["tactics"][0],
                    "rule_ids": set(),
                    "rule_files": set(),
                    "log_sources": set(),
                    "severities": set(),
                },
            )
            entry["rule_ids"].add(meta["id"])
            entry["rule_files"].add(rel)
            entry["log_sources"].add(meta["logsource"])
            entry["severities"].add(meta["severity"])

    tactic_techniques: dict[str, set] = defaultdict(set)
    tactic_rules: dict[str, set] = defaultdict(set)
    for tid, entry in by_technique.items():
        for tactic in entry["tactics"]:
            tactic_techniques[tactic].add(tid)
            tactic_rules[tactic].update(entry["rule_files"])

    tactics = [
        {
            "tactic": tactic,
            "technique_count": len(tactic_techniques[tactic]),
            "rule_count": len(tactic_rules[tactic]),
        }
        for tactic in sorted(tactic_techniques)
    ]

    technique_list = []
    for tid in sorted(by_technique):
        entry = by_technique[tid]
        technique_list.append(
            {
                "technique_id": tid,
                "technique_name": entry["technique_name"],
                "tactic": entry["tactic"],
                "tactics": entry["tactics"],
                "rule_ids": sorted(entry["rule_ids"]),
                "rule_files": sorted(entry["rule_files"]),
                "log_sources": sorted(entry["log_sources"]),
                "severities": sorted(entry["severities"]),
            }
        )

    uncovered = []
    if scope_path.is_file():
        scope = yaml.safe_load(scope_path.read_text(encoding="utf-8")) or {}
        for item in scope.get("uncovered_focus", []) or []:
            tid = str(item["technique_id"]).upper()
            if tid not in techniques:
                raise ValueError(f"{scope_path}: unknown technique_id {tid}")
            uncovered.append(
                {
                    "technique_id": tid,
                    "name": techniques[tid]["name"],
                    "reason": str(item["reason"]),
                }
            )
    uncovered.sort(key=lambda item: item["technique_id"])

    return {
        "attack_version": bundle.get("attack_version"),
        "rule_count": len(rule_techniques),
        "techniques_covered": len(by_technique),
        "tactics": tactics,
        "by_technique": technique_list,
        "by_logsource": dict(sorted(logsource_counts.items())),
        "rule_techniques": dict(sorted(rule_techniques.items())),
        "uncovered_focus": uncovered,
    }


def render_markdown(coverage: dict) -> str:
    lines = [
        "# MITRE ATT&CK coverage",
        "",
        "Generated by `scripts/build_coverage.py` from `attack.*` tags in `rules/`.",
        f"Technique names and tactics come from `scripts/attack_techniques.json` "
        f"(ATT&CK v{coverage.get('attack_version', 'unknown')}, see `coverage/scope.yaml` "
        "for deliberate gaps).",
        "",
        f"- Rules: {coverage['rule_count']}",
        f"- Techniques covered: {coverage['techniques_covered']}",
        f"- Tactics touched: {len(coverage['tactics'])}",
        "",
        "## By tactic",
        "",
        "| Tactic | Techniques | Rules |",
        "|---|---:|---:|",
    ]
    for tactic in coverage["tactics"]:
        lines.append(
            f"| {tactic['tactic']} | {tactic['technique_count']} | {tactic['rule_count']} |"
        )
    lines += ["", "## Heatmap", "", "```text", f"{'tactic':<24}{'rules':>5}  techniques"]
    max_rules = max((t["rule_count"] for t in coverage["tactics"]), default=1)
    for tactic in coverage["tactics"]:
        bar = "#" * max(1, round(tactic["rule_count"] * 20 / max_rules))
        lines.append(
            f"{tactic['tactic']:<24}{tactic['rule_count']:>5}  "
            f"{tactic['technique_count']:>10}  {bar}"
        )
    lines += ["```", "", "## By technique", ""]
    lines.append("| Technique | Name | Tactics | Rules | Log sources | Severities |")
    lines.append("|---|---|---|---:|---|---|")
    for entry in coverage["by_technique"]:
        lines.append(
            f"| {entry['technique_id']} | {entry['technique_name']} | "
            f"{', '.join(entry['tactics'])} | {len(entry['rule_files'])} | "
            f"{', '.join(entry['log_sources'])} | {', '.join(entry['severities'])} |"
        )
    lines += ["", "## Uncovered focus", ""]
    if coverage["uncovered_focus"]:
        lines.append("Techniques intentionally not covered in v1 (`coverage/scope.yaml`):")
        lines.append("")
        lines.append("| Technique | Name | Reason |")
        lines.append("|---|---|---|")
        for item in coverage["uncovered_focus"]:
            lines.append(f"| {item['technique_id']} | {item['name']} | {item['reason']} |")
    else:
        lines.append("None declared.")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", default=str(ROOT / "rules"))
    parser.add_argument("--techniques", default=str(SCRIPT_DIR / "attack_techniques.json"))
    parser.add_argument("--scope", default=str(ROOT / "coverage" / "scope.yaml"))
    parser.add_argument("--out", default=str(ROOT / "reports" / "coverage.json"))
    parser.add_argument("--md", default=str(ROOT / "reports" / "coverage.md"))
    args = parser.parse_args(argv)

    coverage = build_coverage(args.rules, args.techniques, args.scope)
    out = Path(args.out)
    md = Path(args.md)
    out.parent.mkdir(parents=True, exist_ok=True)
    md.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(coverage, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md.write_text(render_markdown(coverage), encoding="utf-8")
    print(
        f"Coverage: {coverage['rule_count']} rules, {coverage['techniques_covered']} "
        f"techniques, {len(coverage['tactics'])} tactics -> {out}, {md}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
