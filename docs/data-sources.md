# Data sources

Every rule in `rules/` maps to one log source below. All fixtures are synthetic:
hand-written events that follow the field shapes of the real source, kept small (1-3
events per file) so they are easy to review and safe to redistribute. No captured
production data is committed. `README.md` points here for field schemas.

## Windows Sysmon `process_creation`

- Sigma logsource: `category: process_creation`, `product: windows`
- Origin: synthetic, shaped from Moneta/Microsoft Sysmon Event ID 1 documentation and
  ATT&CK technique pages (e.g. T1059.001, T1218.005, T1218.010, T1218.011).
- Fields used: `EventID` (1), `Channel`, `Image`, `CommandLine`, `ParentImage`,
  `ParentCommandLine`, `User`, `ProcessGuid`, `ProcessId`, `CurrentDirectory`.
- Fixture path: `tests/fixtures/proc_*/positive.jsonl`, `negative.jsonl`.

## Windows Sysmon `registry_set`

- Sigma logsource: `category: registry_set`, `product: windows`
- Origin: synthetic, shaped from Sysmon Event ID 12/13/14 registry edit records.
- Fields used: `EventID` (13), `TargetObject`, `Details`, `Image`, `User`.
- Mapping notes: pySigma's `sentinel_asim` maps `TargetObject` to `RegistryKey`.

## Windows Sysmon `process_access`

- Sigma logsource: `category: process_access`, `product: windows`
- Origin: synthetic, shaped from Sysmon Event ID 10 ProcessAccess records and
  Mimikatz/procdump behaviour (T1003.001).
- Fields used: `EventID` (10), `TargetImage`, `SourceImage`, `GrantedAccess`, `CallTrace`.

## Windows Security EVTX

- Sigma logsource: `product: windows`, `service: security`
- Origin: synthetic, shaped from Microsoft Learn event ID definitions (4625, 4698, 4720,
  1102) and the roadmap's field table.
- Fields used: `EventID`, `TargetUserName`, `SubjectUserName`, `IpAddress`, `LogonType`,
  `Status`, `LogonProcessName`, `WorkstationName`, `Privileges`, `CommandLine`, `TaskName`,
  `NewUserName`, `UserAccountControl`.
- Tailored Sentinel pipeline: `pipelines/sentinel_windows_security.yml` (`SecurityEvent`
  table).

## Linux auditd

- Sigma logsource: `product: linux`, `service: auditd`
- Origin: synthetic, shaped from auditd `type=EXECVE` records written by `auditctl -a
  always,exit -F arch=b64 -S execve` (fields `comm`, `a0`..`a3`, `key`, `auid`, `uid`).
  No live auditd capture is committed.
- Fields used: `type` (`EXECVE`), `comm`, `a0`, `a1`, `a2`, `a3`, `auid`, `uid`, `key`.
- Field-shape note: fixtures split argv into positional `a0`..`a3` + `comm` (the
  command's basename in auditd), as auditd does. Rules match on `a1`/`a2` for shell
  command strings.
- Tailored Sentinel pipeline: `pipelines/sentinel_linux_auditd.yml` (`LinuxAuditd_CL`).

## Zeek network logs

- Sigma logsource: `product: zeek`, `service: dns|http|conn|ssl`
- Origin: synthetic, shaped from Zeek JSON/TSV log fields (`dns.log`, `http.log`,
  `conn.log`, `ssl.log`) as documented in the Zeek log format docs.
- Fields used: `ts`, `id.orig_h`, `id.resp_h`, `id.resp_p`, `query`, `qtype_name`,
  `rcode_name`, `answers`, `method`, `host`, `uri`, `user_agent`, `request_body_len`,
  `status_code`, `service`, `proto`, `conn_state`, `orig_bytes`, `resp_bytes`,
  `duration`, `server_name`, `validation_status`, `version`, `issuer`, `subject`.
- Tailored Sentinel pipeline: `pipelines/sentinel_zeek.yml` (`ZeekDns_CL`, `ZeekHTTP_CL`,
  `ZeekConn_CL`, `ZeekSSL_CL`).

## Windows Security EVTX — identity / AD rules

- Sigma logsource: `product: windows`, `service: security`
- Origin: synthetic, shaped from Microsoft Learn event definitions for AD events 4648
  (explicit credentials), 4662 (directory service access), 4738 (user account changed),
  4768 (Kerberos TGT), 4769 (Kerberos service ticket), 4771 (pre-auth failed), plus the
  existing 4625/4698/4720/4728/4732/1102 rules.
- Fields used: see the Windows Security section above plus `TicketEncryptionType`,
  `ServiceName`, `PreAuthType`, `Properties`, `FailureCode`, `TargetServerName`,
  `TargetDomainName`, `UserAccountControl`, `TargetUserName`, `SubjectUserName`.
- Tailored Sentinel pipeline: `pipelines/sentinel_windows_security.yml` (`SecurityEvent`).

## Windows directory-service (5136)

- Sigma logsource: `product: windows`, `service: directory-service`
- Origin: synthetic, shaped from Microsoft Learn Directory Service Changes event 5136
  (object modified under an AD partition).
- Fields used: `EventID` (5136), `ObjectDN`, `ObjectClass`, `AttributeLDAPDisplayName`,
  `OperationType`, `SubjectUserName`, `SubjectDomainName`.
- Tailored Sentinel pipeline: `pipelines/sentinel_windows_directory.yml`
  (`WindowsEvent` table; the Kusto backend has no built-in table for this log source).

## AWS CloudTrail

- Sigma logsource: `product: aws`, `service: cloudtrail`
- Origin: synthetic, shaped from AWS CloudTrail record contents documentation and the
  AWS docs example CloudTrail events; fixture events are trimmed to the fields each rule
  reads plus a few context fields.
- Fields used: `eventVersion`, `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress`,
  `userAgent`, `errorCode`, `userIdentity.type`, `userIdentity.arn`,
  `userIdentity.accountId`, `requestParameters.policy`, `requestParameters.policyArn`,
  `requestParameters.x-amz-acl`, `requestParameters.cidrIp`,
  `requestParameters.setAsDefault`, `requestParameters.userName`,
  `additionalEventData.MFAUsed`, `responseElements.ConsoleLogin`.
- Tailored Sentinel pipeline: `pipelines/sentinel_aws_cloudtrail.yml`
  (`AWSCloudTrail` table; maps dotted nested `requestParameters.*` /
  `additionalEventData.*` names to flat columns because the Kusto backend quotes
  dotted identifiers as string literals).

## Conversion pipelines and field names

- `windows` + `process_creation` -> `splunk_windows`, `ecs_windows`, `sentinel_asim`
  (table `imProcessCreate`).
- `windows` + `registry_set` -> `splunk_windows`, `ecs_windows`, `sentinel_asim`
  (table `imRegistry`).
- `windows` + `process_access|image_load|network_connection` ->
  `pipelines/sentinel_windows_sysmon.yml` (Sentinel tables `DeviceEvents`,
  `DeviceImageLoadEvents`, `DeviceNetworkEvents`) for Kusto; other targets use the
  standard pipelines.
- `windows` + `service: security` -> `pipelines/sentinel_windows_security.yml`
  (`SecurityEvent`) for Kusto.
- `linux` + `auditd` -> `pipelines/sentinel_linux_auditd.yml` (`LinuxAuditd_CL`) for Kusto.
- `zeek` -> `pipelines/sentinel_zeek.yml` for Kusto.
- `aws` + `cloudtrail` -> `pipelines/sentinel_aws_cloudtrail.yml` (`AWSCloudTrail`) for
  Kusto.
- `windows` + `service: directory-service` -> `pipelines/sentinel_windows_directory.yml`
  (`WindowsEvent`) for Kusto.

Details of the pinned pySigma/sigma-cli versions and observed deviations are in the main
`README.md` and `docs/sigma-targets.txt`.
