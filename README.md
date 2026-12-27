# Detection-as-Code

Sigma rule library with CI-validated conversions to Splunk SPL, Microsoft Sentinel KQL
and Elastic EQL, fixture-tested detections, an auto-generated MITRE ATT&CK coverage map,
and a false-positive tuning log.

## Status

Week 3 complete: 84 rules (19 Windows process_creation, 2 registry_set, 1 process_access,
4 Windows Security, 20 Linux auditd, 15 Zeek, 15 AWS CloudTrail, 8 Windows AD/identity),
fixture pairs for all, `dettest` evaluator, false-positive tuning log (`tuning/`), fixture
and tuning CI gates, `data/SOURCES.md` and data-source docs. Coverage map and metrics land
in Week 4.

There is no `scripts` package wrapper for `python -m scripts.lint_metadata`; use
`python scripts/lint_metadata.py rules/` as shown.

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

## Offline evaluator (`dettest`)

`python -m dettest rules/ tests/fixtures/` evaluates every rule against its
`positive.jsonl` / `negative.jsonl` fixtures and exits nonzero if a positive event does not
match, a negative event matches, a fixture is missing/empty, or a rule uses an unsupported
feature. Add `--json` for a machine-readable report.

Supported: field modifiers `contains`, `startswith`, `endswith`, `all`, `any`, `gt`/`lt`/
`gte`/`lte`, `re`, `i`/`m`/`s` flags, `*`/`?` wildcards, `|` lists, nested selection lists,
`and`/`or`/`not` with parentheses, nested mapping field lookups (`userIdentity.type`),
numeric/boolean values, `--verbose` and `--json` output.
Unsupported (raises `UnsupportedFeature` instead of silently ignoring): backslash/escape
modifiers, CIDR/base64 (`|base64offset`, etc.), field-references in conditions, `near`,
aggregation expressions (`| count()`), `timeframe`, `|exists`, `|windash`, `|cased`.
Keywords in plain lists are unsupported too; use field mappings.
Note: `|gt` on a string field treats the value as a number and returns no-match when the
value is not numeric.

## Measured so far (Week 3)

| Metric | Value | Command |
|---|---|---|
| Rules | 84 | `find rules -name '*.yml' \| wc -l` |
| Rules with positive + negative fixture | 84/84 | `python -m pytest tests/test_library_contract.py -q` |
| Fixture events | 191 | `find tests/fixtures -name '*.jsonl' -exec cat {} + \| wc -l` |
| Converted queries | 252 (84 per target) | `bash scripts/convert.sh` |
| `sigma check rules/` | 0 errors, 0 issues | `sigma check rules/` |
| `dettest` | 84 rules passed (97 positive events matched, 0 negative events matched, 94 rejected) | `python -m dettest rules/ tests/fixtures/` |
| Fixture check | 84 rules, 0 problems | `python scripts/check_fixtures.py rules tests/fixtures` |
| Tuning entries | 5 (3 closed with commit, 2 accepted risk) | `tuning/false-positives.yaml` |
| pytest | 21 passed | `python -m pytest tests/ -q` |

Rule mix: Windows 26 (process_creation 19, registry_set 2, process_access 1, security 4),
Linux auditd 20, Zeek 15, AWS CloudTrail 15, Windows AD/identity 8. `docs/data-sources.md`
lists each source, field shape and origin; `data/SOURCES.md` lists the public references
and licences used for synthetic fixture field shapes.

## Roadmap deviations observed with installed tooling

- Roadmap says `sigma convert -t sentinel`; installed sigma-cli 3.1.0 only lists `kusto`.
- Roadmap's `sentinel_asim` pipeline drops `EventID` and rejects Security-channel fields;
  `pipelines/sentinel_windows_security.yml` maps those rules onto `SecurityEvent`.
- Current ATT&CK data renamed several roadmap tags (for example old `attack.t1070.001` now
  resolves to `attack.t1685.005`, `attack.t1562.001` to `attack.t1685`, `attack.t1574.002`
  to `attack.t1574.001`). Rules use the current IDs accepted by `sigma check`.
- CloudTrail fixtures use nested JSON objects (`requestParameters.policy`,
  `userIdentity.type`, `additionalEventData.MFAUsed`) because real CloudTrail records are
  nested. The Kusto backend quotes dotted field names as string literals, so
  `pipelines/sentinel_aws_cloudtrail.yml` maps those fields to flat columns.
- `service: directory-service` has no built-in Kusto table; added
  `pipelines/sentinel_windows_directory.yml` (`WindowsEvent`).
- The regex in `aws_s3_bucket_policy_public.yml` uses `|re` after `sigma check` flagged
  `EscapedWildcardIssue` for `\*` in a wildcard string.
- Fixtures are synthetic rather than captured from public EVTX/auditd datasets;
  `data/SOURCES.md` records the references used and the template for adding real captures.
- The CI workflow has a single job plus the fixture/tuning/build-freshness gates; the
  separate `coverage` job lands in Week 4 with `reports/coverage.json`.
