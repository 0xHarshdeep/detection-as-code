# Atomic lab runbook

How to validate rules against real Atomic Red Team tests safely. `mapping.yaml` links
rules to upstream tests; this runbook is the procedure.

## Safety rules

- Run only in a disposable VM or container you own; take a snapshot first and revert
  after each run.
- Never run these on a production host, corporate laptop, or a cloud account that holds
  real data or billing.
- Tests marked `safety: destructive` (T1490 shadow copy deletion) or
  `safety: cost_or_cloud_account` (AWS CloudTrail/IAM/EC2) need a throwaway VM or a
  dedicated sandbox AWS account with a budget alarm. These were not executed here.
- `safety: host_firewall` (netsh/COM firewall changes) disconnects the host from the
  network — use console access.
- `safety: network_egress` tests download from the internet; use a lab network.
- Atomics are third-party code. Read `atomics/<T>/<T>.yaml` before running; do not run
  `atomic-operator` or `Invoke-AtomicRedTeam` against hosts you don't own.

## Linux lab (auditd + Zeek)

1. Start a throwaway VM (any free Linux distro) or container with `--privileged` and
   `auditd` installed.
2. Load audit rules from the repo's rule coverage, e.g.:
   `auditctl -a always,exit -F arch=b64 -S execve -k exec`
3. Run one safe atomic test, for example:
   - `T1059.004` `dca...` / "Detecting pipe-to-shell" (`curl -s <url> | bash`)
   - `T1070.003` `a934276e-2be5-4a36-93fd-98adbb5bd4fc` "Clear Bash history (rm)"
   - `T1548.001` `759055b3-3885-4582-a8ec-c00c9d64dd79` "Set a SetUID flag on file"
   - `T1547.006` `687dcb93-9656-4853-9c36-9977315e9d23` "Linux - Load Kernel Module via
     insmod"
4. Export audit lines with `ausearch -k exec -i` or `aureport`, then map them to the
   fixture schema in `docs/data-sources.md` (`type: EXECVE`, `comm`, `a0`–`a3`).
5. Sanitise usernames, hostnames and IPs to the documentation ranges
   (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) before committing any fixture.
6. Run `python -m dettest rules/ tests/fixtures/` and compare the match result with the
   rule's expected log source and evidence in `mapping.yaml`.

## Windows lab (Sysmon + Security + AD)

1. Use a Windows 11 evaluation VM with Sysmon installed (SwiftOnSecurity or
   sysmon-modular config) and an isolated AD lab (e.g. a Windows Server evaluation VM
   or a free tier lab) for Kerberos/DCSync rules.
2. Run the Atomic test from `mapping.yaml` (e.g. `proc_certutil_download` with
   `dd3b61dd-7bbc-48cd-ab51-49ad1a776df0`, `proc_regsvr32_squiblydoo` with
   `c9d0c4ef-8a96-4794-a75b-3d3a5e6f2a36`).
3. Export events with `wevtutil epl` or `Get-WinEvent`, compare field names against
   `tests/fixtures/<rule>/positive.jsonl`, and record any mismatch in
   `docs/data-sources.md`.
4. Revert the snapshot after each test.

## AWS CloudTrail lab

1. Use a sandbox account you can destroy (never a shared/production account). Enable
   CloudTrail to an S3 bucket or use the Event history (90 days free).
2. Run the mapped API call (for example `aws iam create-user`, `aws cloudtrail
   stop-logging`) in the sandbox, then download the event via
   `aws cloudtrail lookup-events` or the S3 JSON object.
3. Compare the record with `tests/fixtures/<rule>/positive.jsonl`; note that CloudTrail
   nested fields (`requestParameters.*`, `userIdentity.*`) are expected.
4. Delete the trail, bucket, IAM user and key afterwards; check the billing page.

## Status

This repo has **not** executed Atomic tests in the lab: `mapping.yaml` is a documentation
link (44 rules, 2026-12-27), and all 84 rule fixtures are synthetic events written to
the field shapes documented in `docs/data-sources.md` and `data/SOURCES.md`.
