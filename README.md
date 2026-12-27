# Detection-as-Code

Sigma rule library with CI-validated conversions to Splunk SPL, Microsoft Sentinel KQL
and Elastic EQL, fixture-tested detections, an auto-generated MITRE ATT&CK coverage map,
and a false-positive tuning log.

## Status

Week 1 complete: repo skeleton, 15 Windows rules, fixture pairs, conversion script,
metadata linter and pre-commit hooks. Offline rule evaluation (`dettest`), Linux/cloud/network
rules, CI workflow, coverage map and tuning log land in Weeks 2-4.

## Quickstart

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
sigma list targets
make validate
make convert
make test
```

## Pinned toolchain

Measured with `pip check` on Python 3.14.10:

| Package | Version |
|---|---|
| sigma-cli | 3.1.0 |
| pySigma | 1.5.1 |
| pySigma-backend-splunk | 2.1.0 |
| pySigma-backend-elasticsearch | 2.0.3 |
| pySigma-backend-microsoft365defender | 0.3.2 |
| pySigma-backend-kusto | 1.0.1 |

Target names in this version are `splunk`, `kusto` (Sentinel KQL) and `eql` (Elastic EQL);
there is no `sentinel` target identifier. Pipelines used by `scripts/convert.sh`:
`splunk_windows`, `ecs_windows`, `sentinel_asim`, plus `pipelines/sentinel_windows_security.yml`
for Security-channel rules. `docs/sigma-targets.txt` records the installed target and pipeline list.

## Repo layout

```text
rules/        Sigma YAML by log source
pipelines/    pySigma processing pipeline overrides
tests/        fixtures + pytest checks
scripts/      convert.sh, lint_metadata.py
build/        generated splunk/, sentinel/, elastic/ queries
```

## Measured so far (Week 1)

| Metric | Value | Command |
|---|---|---|
| Rules | 15 | `find rules -name '*.yml' \| wc -l` |
| Rules with positive + negative fixture | 15/15 | `python -m pytest tests/test_week1_acceptance.py -q` |
| Fixture events | 30 | `find tests/fixtures -name '*.jsonl' -exec cat {} + \| wc -l` |
| Converted queries | 45 (15 per target) | `bash scripts/convert.sh` |
| `sigma check rules/` | 0 errors, 0 issues | `sigma check rules/` |

## Roadmap deviations observed with installed tooling

- Roadmap says `sigma convert -t sentinel`; installed sigma-cli 3.1.0 only lists `kusto`.
- Roadmap's `sentinel_asim` pipeline drops `EventID` and rejects Security-channel fields;
  `pipelines/sentinel_windows_security.yml` maps those rules onto `SecurityEvent`.
- Current ATT&CK data renamed several roadmap tags (for example old `attack.t1070.001` now
  resolves to `attack.t1685.005`, `attack.t1562.001` to `attack.t1685`, `attack.t1574.002`
  to `attack.t1574.001`). Rules use the current IDs accepted by `sigma check`.
