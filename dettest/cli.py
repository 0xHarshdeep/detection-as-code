import argparse
import json
import sys
from pathlib import Path

from .loader import UnsupportedFeature, load_fixture, load_rule, rule_paths
from .matcher import match_event


def evaluate_rule(rule_path, fixtures_dir):
    rule_path = Path(rule_path)
    fixture_dir = Path(fixtures_dir) / rule_path.stem
    result = {
        "rule": str(rule_path),
        "fixtures": str(fixture_dir),
        "positive_total": 0,
        "positive_matched": 0,
        "negative_total": 0,
        "negative_matched": 0,
        "passed": False,
        "error": None,
    }
    missing = [
        fixture_dir / name
        for name in ("positive.jsonl", "negative.jsonl")
        if not (fixture_dir / name).is_file()
    ]
    if missing:
        result["error"] = "missing fixture: " + ", ".join(str(p) for p in missing)
        return result
    try:
        rule = load_rule(rule_path)
        positives = load_fixture(fixture_dir / "positive.jsonl")
        negatives = load_fixture(fixture_dir / "negative.jsonl")
        result["positive_total"] = len(positives)
        result["negative_total"] = len(negatives)
        for name, events in (("positive", positives), ("negative", negatives)):
            if not events:
                result["error"] = f"empty fixture: {fixture_dir / (name + '.jsonl')}"
                return result
        result["positive_matched"] = sum(
            match_event(rule, event, str(rule_path)) for event in positives
        )
        result["negative_matched"] = sum(
            match_event(rule, event, str(rule_path)) for event in negatives
        )
        result["passed"] = (
            result["positive_matched"] == len(positives) and result["negative_matched"] == 0
        )
    except (UnsupportedFeature, ValueError) as exc:
        result["error"] = str(exc)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dettest", description="Evaluate Sigma rules against JSONL fixtures")
    parser.add_argument("rules_dir")
    parser.add_argument("fixtures_dir")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args(argv)

    paths = rule_paths(args.rules_dir)
    if not paths:
        print(f"No rules found in {args.rules_dir}", file=sys.stderr)
        return 1

    results = [evaluate_rule(path, args.fixtures_dir) for path in paths]
    failures = [r for r in results if not r["passed"]]
    ok = not failures

    if args.as_json:
        payload = {
            "passed": ok,
            "rules": len(results),
            "failures": len(failures),
            "results": results,
        }
        print(json.dumps(payload, indent=2))
    else:
        for result in failures:
            if result["error"] and result["error"].startswith("missing fixture: "):
                print(f"MISSING FIXTURE: {result['rule']} ({result['error'][17:]})")
            elif result["error"]:
                print(f"FAIL {result['rule']}: {result['error']}")
            else:
                print(
                    f"FAIL {result['rule']}: positive "
                    f"{result['positive_matched']}/{result['positive_total']} matched, "
                    f"negative {result['negative_matched']}/{result['negative_total']} matched"
                )
        if ok:
            positives = sum(r["positive_matched"] for r in results)
            negatives = sum(r["negative_matched"] for r in results)
            print(
                f"dettest: {len(results)} rules passed "
                f"({positives} positive events matched, {negatives} negative events matched, "
                f"{sum(r['negative_total'] for r in results)} rejected)."
            )
        else:
            print(f"dettest: {len(failures)} of {len(results)} rules failed.")
        if args.verbose:
            for result in results:
                status = "PASS" if result["passed"] else "FAIL"
                print(
                    f"{status} {result['rule']} "
                    f"positive={result['positive_matched']}/{result['positive_total']} "
                    f"negative_matched={result['negative_matched']}/{result['negative_total']}"
                )
    return 0 if ok else 1
