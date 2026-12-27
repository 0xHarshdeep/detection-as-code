# CI failure demo (local reproduction)

CI runs the same commands as `make all`: lint metadata, `sigma check`, convert, pytest and
`dettest`. Each gate was verified by breaking something deliberately and reverting.

## 1. Broken rule condition

`rules/windows/security/sec_log_cleared.yml` condition changed from `selection` to
`selectionn`:

```
$ python -m dettest rules/ tests/fixtures/
FAIL rules/windows/security/sec_log_cleared.yml: rules/windows/security/sec_log_cleared.yml: unknown selection 'selectionn' in condition
dettest: 1 of 84 rules failed.
$ echo $?
1
```

`sigma check rules/` also fails on the missing selection (nonzero exit). Reverting the
file returns `dettest: 84 rules passed (...)`.

## 2. Rule without fixtures

A copy of a rule at `orphan_rule.yml` with no fixture folder:

```
$ python -m dettest /tmp/orph/rules /tmp/orph/fixtures
MISSING FIXTURE: /tmp/orph/rules/orphan_rule.yml (/tmp/orph/fixtures/orphan_rule/positive.jsonl, /tmp/orph/fixtures/orphan_rule/negative.jsonl)
dettest: 1 of 1 rules failed.
$ echo $?
1
```

In the repo, `tests/test_library_contract.py::test_every_rule_has_positive_and_negative_fixture`
also fails with the missing path.

## 3. Missing positive fixture (Week 3 gate)

`tests/fixtures/proc_certutil_download/positive.jsonl` removed:

```
$ python scripts/check_fixtures.py rules tests/fixtures
MISSING FIXTURE: rules/windows/process_creation/proc_certutil_download.yml: tests/fixtures/proc_certutil_download/positive.jsonl
Fixture check: 84 rules, 1 problems.
$ echo $?
1
$ python -m dettest rules/ tests/fixtures/
MISSING FIXTURE: rules/windows/process_creation/proc_certutil_download.yml (tests/fixtures/proc_certutil_download/positive.jsonl)
dettest: 1 of 84 rules failed.
$ echo $?
1
```

## 4. Invalid ATT&CK tag (metadata gate)

Tag changed to `attack.tXXXX` in the same rule:

```
$ python scripts/lint_metadata.py rules/
rules/windows/process_creation/proc_certutil_download.yml: needs at least one attack.tXXXX[.YYY] tag
rules/windows/process_creation/proc_certutil_download.yml: malformed attack tag 'attack.tXXXX'
Metadata lint failed: 2 error(s) in 84 rules.
$ echo $?
1
```

`sigma check rules/` also exits 1 with `InvalidTagFormatIssue` and
`InvalidATTACKTagIssue`. Reverting both changes returns 0 for every gate.

## New rule without fixtures in CI

Adding a rule under `rules/` without a fixture directory fails both pytest (contract test)
and `dettest` (exit 1, message names the missing `positive.jsonl` / `negative.jsonl`).
