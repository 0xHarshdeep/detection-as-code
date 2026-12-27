# Detection-as-Code

[![CI](https://github.com/0xHarshdeep/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/0xHarshdeep/detection-as-code/actions/workflows/ci.yml)
![Sigma](https://img.shields.io/badge/rules-Sigma-blue)
![Rules](https://img.shields.io/badge/rules-84-informational)
![License](https://img.shields.io/badge/license-MIT-green)

> Sigma rule library with CI-validated conversions to Splunk SPL, Microsoft Sentinel KQL and Elastic EQL, fixture-tested detections, an auto-generated MITRE ATT&CK coverage map, and a false-positive tuning log.

## What this is

- **Source of truth:** `rules/` — 84 Sigma YAML rules across Windows/Sysmon, Linux/auditd, AWS CloudTrail, network (Zeek) and Windows AD/identity.
- **Generated, never hand-edited:** `build/splunk/*.spl`, `build/sentinel/*.kql`, `build/elastic/*.eql` via `sigma-cli` / pySigma, plus `reports/coverage.{json,md}` and `reports/metrics.md` from scripts.
- **Tested:** every rule has `positive.jsonl` and `negative.jsonl` fixtures; `python -m dettest` proves it alerts on the bad log and stays quiet on the benign log.
- **CI gate:** validate → convert → coverage → test; a PR with an untested or uncompilable rule, or with stale generated files, fails.
- **Coverage & tuning:** ATT&CK tags build the coverage map, `coverage/scope.yaml` records deliberate gaps, and `tuning/false-positives.yaml` records every noise fix with a fixture and commit.

## Architecture

```text
developer edits rules/*/*.yml + tests/fixtures/<rule>/{positive,negative}.jsonl
        |
        v
  make validate   scripts/lint_metadata.py  ->  sigma check rules/
  make convert    sigma convert -t splunk|kusto|eql  ->  build/{splunk,sentinel,elastic}/
  make coverage   build_coverage.py -> reports/coverage.{json,md}
                  build_metrics.py  -> reports/metrics.md
  make test       pytest tests/  +  python -m dettest  +  check_fixtures.py
        |
        v
  commit rules/, fixtures, build/ and reports/ together  ->  GitHub Actions CI
                                                              (same commands + stale diff)
        |
        v
  atomic/mapping.yaml + atomic/lab-runbook.md  ->  optional manual lab capture
```

| Component | Responsibility | Tech |
|---|---|---|
| Rule corpus | Hand-written Sigma YAML, one rule per file, grouped by log source | YAML + Sigma spec |
| Fixtures | Positive and negative JSON log events per rule | JSON lines |
| Validator | Metadata/UUID/tag lint, Sigma schema and condition check | `scripts/lint_metadata.py`, `sigma check` |
| Converter | Convert Sigma to SPL / KQL / EQL | `sigma-cli`, custom pySigma pipelines in `pipelines/` |
| Test harness | Evaluate rule detection logic against fixtures | `dettest` package |
| Coverage builder | Group ATT&CK tags by tactic and technique, list deliberate gaps | `scripts/build_coverage.py` |
| Metrics builder | Count rules, sources, severities, conversion, fixture pass rates, tuning, Atomic links | `scripts/build_metrics.py` |
| Tuning log | Record false positive fixes with commit refs and accepted risks | `tuning/false-positives.yaml` |
| Atomic mapping | Link rules to Atomic Red Team tests, expected log source and evidence | `atomic/mapping.yaml` + runbook |
| CI pipeline | Enforce gates on push/PR | GitHub Actions |

## Quickstart (local)

```bash
git clone https://github.com/0xHarshdeep/detection-as-code.git
cd detection-as-code
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
sigma list targets     # confirm backend target names for your pinned versions
make validate
make convert
make test
make coverage
# or: make all
```

Requirements: Python 3.11+, `sigma-cli` 3.1.0 + three pySigma backends (pinned in `requirements.txt`), Git. `make all` takes about 3.5 minutes locally (pytest runs `dettest` over 84 rules). Optional: Docker for the manual lab.

Installed target names are `splunk`, `kusto` (Sentinel KQL) and `eql` (Elastic EQL); there is no `sentinel` target. Pipelines used by `scripts/convert.sh`: `splunk_windows`, `ecs_windows`, `sentinel_asim`, plus the custom `pipelines/sentinel_*.yml` for Security, Sysmon non-process_creation categories, Linux auditd, Zeek, CloudTrail and directory-service logs. `docs/sigma-targets.txt` records the installed target and pipeline list.

## Add a rule (the workflow this project enforces)

1. Copy a nearby rule in `rules/<source>/<category>/`, generate a fresh UUID (`uuidgen`), change title/description/tags/logsource/detection.
2. Create `tests/fixtures/<rule stem>/positive.jsonl` (an event that must match) and `negative.jsonl` (a realistic near-miss).
3. Run `make all` locally.
4. Commit the rule, fixtures, regenerated `build/` and `reports/` together and open a PR. CI must be green.

To add a new source or category, also add a pySigma pipeline under `pipelines/` and a branch in `scripts/convert.sh`; document the field shape in `docs/data-sources.md`.

## Offline evaluator (`dettest`)

`python -m dettest rules/ tests/fixtures/` evaluates every rule against its fixtures and exits nonzero if a positive event does not match, a negative event matches, a fixture is missing/empty, or a rule uses an unsupported feature. Add `--json` for machine-readable output, `--verbose` for per-rule lines.

Supported: field modifiers `contains`, `startswith`, `endswith`, `all`, `any`, `gt`/`lt`/`gte`/`lte`, `re`, `i`/`m`/`s` flags, `*`/`?` wildcards, `|` lists, nested selection lists, `and`/`or`/`not` with parentheses, nested mapping lookups (`userIdentity.type`), numeric/boolean values.
Unsupported (raises `UnsupportedFeature` instead of silently ignoring): backslash/escape modifiers, CIDR/base64 (`|base64offset`, etc.), field references in conditions, `near`, aggregation expressions, `timeframe`, `|exists`, `|windash`, `|cased`; keyword lists in plain selections are unsupported too. `|gt` on a string field treats the value as a number and returns no-match when it is not numeric.

## Results

| Metric | Value | How measured |
|---|---|---|
| Rules | 84 | `find rules -name '*.yml' \| wc -l` |
| Rules by source (Windows / Linux / Cloud / Network / Identity) | 26 / 20 / 15 / 15 / 8 | `python scripts/build_metrics.py` |
| Rules by severity (critical / high / medium / low / other) | 3 / 32 / 37 / 12 / 0 | `python scripts/build_metrics.py` |
| ATT&CK techniques covered | 59 across 13 tactics | `reports/coverage.json` -> `techniques_covered` |
| Rules with positive + negative fixtures | 84/84 (100%) | `python scripts/check_fixtures.py rules tests/fixtures` |
| Fixture events | 191 | `find tests/fixtures -name '*.jsonl' -exec cat {} + \| wc -l` |
| Positive fixture pass rate | 100% (97/97 events) | `python -m dettest rules/ tests/fixtures/` |
| Negative fixture pass rate | 100% (94/94 events) | same |
| Conversion success (SPL / KQL / EQL) | 100% / 100% / 100% (84/84 each, 252 files) | `bash scripts/convert.sh` |
| `sigma check rules/` | 0 errors, 0 issues | `sigma check rules/` |
| False-positive tuning entries logged | 5 (3 closed with negative fixture, 2 accepted risk) | `tuning/false-positives.yaml` |
| Rules linked to Atomic Red Team tests | 44 (52.4%, 47 tests) | `atomic/mapping.yaml`, `reports/metrics.md` |
| pytest | 25 passed | `python -m pytest tests/ -q` |
| CI runtime | not measured (no GitHub remote configured yet; local `make all` 3m23s-3m35s) | `time make all` |

_Measurement date/commit: 2026-12-27, commit c18c99a. Values are generated by scripts; not hand-typed estimates._

Rule mix: Windows 26 (process_creation 19, registry_set 2, process_access 1, security 4), Windows AD/identity 8 (security 7, directory-service 1), Linux auditd 20, Zeek 15 (conn 5, dns 4, http 4, ssl 2), AWS CloudTrail 15.

## Coverage map (summary)

```text
tactic                  rules  techniques
collection                  2           1  ##
command-and-control        12           6  #########
credential-access           8           8  ######
defense-impairment         14          11  ###########
discovery                   1           1  #
execution                  11           9  ########
exfiltration                3           1  ##
impact                      1           1  #
initial-access              3           2  ##
lateral-movement            2           2  ##
persistence                26          15  ####################
privilege-escalation       22          14  #################
stealth                    13          11  ##########
```

Full table with technique names and rule IDs: `reports/coverage.md`. Machine-readable: `reports/coverage.json`. Deliberate gaps (`uncovered_focus`): T1055, T1021.001, T1550.002, T1486, T1059.003, T1546, T1036, T1566 with reasons in `coverage/scope.yaml`.

## Repo map

```text
rules/        Sigma rules by log source (source of truth)
pipelines/    pySigma processing pipelines / field maps
tests/        fixtures + pytest gates
dettest/      offline sigma-subset evaluator
scripts/      convert, coverage, metrics, metadata lint, fixture check
build/        generated SPL / KQL / EQL
reports/      coverage.json, coverage.md, metrics.md
tuning/       false-positive log
atomic/       Atomic Red Team mapping + lab runbook
coverage/     scope.yaml (deliberate ATT&CK gaps)
data/         sample data provenance (SOURCES.md)
docs/         data sources, target list, CI failure demos, demo walkthrough
```

## Demo / walkthrough

`docs/demo.md`: add a rule without fixtures, watch `dettest` and `check_fixtures.py` fail, add positive/negative fixtures, watch `make all` pass and the coverage report change, then the PR checks. `docs/ci-fail-demo.md` has local reproductions of each gate failing (broken condition, missing fixture, invalid tag).

## Limitations and what is out of scope

- Converted queries are generated and reviewed but not executed against a production Splunk/Sentinel/Elastic instance; `atomic/lab-runbook.md` describes the optional manual lab.
- `dettest` implements the documented subset of Sigma semantics above; unsupported features raise explicit errors instead of passing silently.
- No real-time alerting, case management, or EDR telemetry; memory-only techniques (e.g. T1055) and techniques needing telemetry that is not collected are listed in `reports/coverage.json -> uncovered_focus`.
- Fixtures are small synthetic JSONL samples for regression testing, not captures from production volumes; `data/SOURCES.md` records the field-shape references and how to add real captures.
- Atomic tests are mapped, not executed in this repo; `atomic/lab-runbook.md` is the procedure.
- The CI badge points at the intended GitHub repo; no remote is configured from this working copy, so the workflow has only been run locally.

## Data sources and licences

See `data/SOURCES.md` (references used for field shapes, ATT&CK v20.2 CC BY 4.0 attribution, how to add real captures). No personal or production data is included. Rule and code licence: MIT (`LICENSE`).

## Roadmap (v2 ideas)

- [ ] optional Docker lab execution for converted queries against Splunk Free / Elasticsearch
- [ ] Sigma correlation rules (e.g. T1550.002 pass-the-hash correlation)
- [ ] alert triage helper script over generated queries
- [ ] Terraform/SIEM deployment mapping
- [ ] HTML coverage heatmap
- [ ] replace synthetic fixtures with sanitised real captures where licences allow
- [ ] rules for RDP, host firewall and discovery gaps listed in `coverage/scope.yaml`

## Interview talking points

1. Why Sigma as source of truth (one rule, many SIEMs; conversion limits; custom pipelines where `sentinel_asim` has no table).
2. How CI blocks untested rules (validate → convert → fixture presence → evaluator → stale report diff).
3. How the offline evaluator handles Sigma modifiers (supported list, explicit `UnsupportedFeature` otherwise).
4. How false positives are tuned without deleting coverage (tuning log, negative fixture, narrowing filters).
5. What is a realistic ATT&CK gap (T1055 lacks memory telemetry; T1550.002 needs correlation).
6. Where installed tooling diverged from the spec (`kusto` not `sentinel`, renamed ATT&CK IDs, CloudTrail nested fields).

## License

MIT for code and rules. Reference material and sample data notes in `data/SOURCES.md`.
