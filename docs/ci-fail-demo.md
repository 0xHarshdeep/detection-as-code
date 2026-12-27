# CI failure demo (local reproduction)

CI runs the same commands as `make all`: lint metadata, `sigma check`, convert, pytest and
`dettest`. Each gate was verified by breaking something deliberately and reverting.

## 1. Broken rule condition

`rules/windows/security/sec_log_cleared.yml` condition changed from `selection` to
`selectionn`:

```
$ python -m dettest rules/ tests/fixtures/
FAIL rules/windows/security/sec_log_cleared.yml: rules/windows/security/sec_log_cleared.yml: unknown selection 'selectionn' in condition
dettest: 1 of 51 rules failed.
$ echo $?
1
```

`sigma check rules/` also fails on the missing selection (nonzero exit). Reverting the
file returns `dettest: 51 rules passed (...)`.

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

## New rule without fixtures in CI

Adding a rule under `rules/` without a fixture directory fails both pytest (contract test)
and `dettest` (exit 1, message names the missing `positive.jsonl` / `negative.jsonl`).
