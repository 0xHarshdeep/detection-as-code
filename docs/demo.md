# Demo walkthrough (3-5 minutes)

Scripted flow: add a rule without fixtures, watch the gates fail, add fixtures,
watch `make all` pass and the coverage report change. The outputs below were copied
from a run in a fresh clone on branch `demo/encoded-powershell`.

## 0. Setup

```bash
git clone https://github.com/0xHarshdeep/detection-as-code.git
cd detection-as-code
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
git checkout -b demo/encoded-powershell
```

## 1. Add a rule without fixtures

Create `rules/windows/process_creation/proc_encoded_powershell.yml`:

```yaml
title: PowerShell Encoded Command Execution
id: d2a4c8f1-7b3e-4f5a-9c6d-0e1f2a3b4c5d
status: experimental
description: Detects PowerShell started with an encoded command flag, a common loader pattern.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: demo contributor
date: 2026/12/27
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\powershell.exe'
  selection_enc:
    CommandLine|contains:
      - '-enc '
      - '-EncodedCommand'
  condition: selection_img and selection_enc
level: high
falsepositives:
  - Management tooling that wraps scripts in encoded commands
```

The static checks pass, so the failure comes from the test gate:

```text
$ python scripts/lint_metadata.py rules
Metadata lint passed for 85 rules.
$ sigma check rules | tail -3
No rule errors found.
No condition errors found.
No validation issues found.
$ bash scripts/convert.sh
Converted 255 queries from 85 rules.
```

Then the gates reject it:

```text
$ python -m dettest rules tests/fixtures
MISSING FIXTURE: rules/windows/process_creation/proc_encoded_powershell.yml (tests/fixtures/proc_encoded_powershell/positive.jsonl, tests/fixtures/proc_encoded_powershell/negative.jsonl)
dettest: 1 of 85 rules failed.
$ echo $?
1
$ python scripts/check_fixtures.py rules tests/fixtures
MISSING FIXTURE: rules/windows/process_creation/proc_encoded_powershell.yml: tests/fixtures/proc_encoded_powershell/positive.jsonl
MISSING FIXTURE: rules/windows/process_creation/proc_encoded_powershell.yml: tests/fixtures/proc_encoded_powershell/negative.jsonl
Fixture check: 85 rules, 2 problems.
```

`make all` stops at the metrics step with exit code 2. It also rewrites
`reports/coverage.json`, `reports/coverage.md` and `reports/metrics.md` (85 rules),
which is the change the CI "stale reports" check wants committed with the PR.

## 2. Add the fixtures

Create `tests/fixtures/proc_encoded_powershell/positive.jsonl` (encoded command):

```json
{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ==", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CORP\\jdoe", "ProcessId": 5120}
```

and `tests/fixtures/proc_encoded_powershell/negative.jsonl` (plain script file):

```json
{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -NoProfile -File C:\\Scripts\\health-check.ps1", "ParentImage": "C:\\Windows\\System32\\cmd.exe", "User": "CORP\\jdoe", "ProcessId": 5132}
```

## 3. `make all` passes and coverage changes

```text
$ make all
Metadata lint passed for 85 rules.
Found 0 errors, 0 condition errors and 0 issues.
Converted 255 queries from 85 rules.
Coverage: 85 rules, 59 techniques, 13 tactics -> reports/coverage.json, reports/coverage.md
Metrics written to reports/metrics.md
25 passed in 110.58s (0:01:50)
dettest: 85 rules passed (98 positive events matched, 0 negative events matched, 95 rejected).
Fixture check: 85 rules, 0 problems.
$ echo $?
0
```

Coverage diff (`git diff reports/coverage.md`):

```text
-- Rules: 84
+- Rules: 85
-| execution | 9 | 11 |
+| execution | 9 | 12 |
-| T1059.001 | PowerShell | execution | 1 | windows:process_creation | high |
+| T1059.001 | PowerShell | execution | 2 | windows:process_creation | high |
```

The technique count stays at 59 because T1059.001 was already covered; the
per-technique rule count and the execution tactic count rise by one.

## 4. Open a PR

```bash
git add rules tests/fixtures reports build
git commit -m "feat: add PowerShell encoded command rule"
git push -u origin demo/encoded-powershell
gh pr create --fill
```

CI (`.github/workflows/ci.yml`) runs lint, `sigma check`, convert, pytest, `dettest`,
fixture check, coverage and the stale-report diff. On a branch like this it would
fail on missing fixtures until the fixture files are added, and fail on the
stale-report step until the regenerated `reports/` and `build/` files are committed.
Local reproductions of each failing step are in `docs/ci-fail-demo.md`.
