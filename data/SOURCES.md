# Data sources

All fixtures in `tests/fixtures/` are synthetic events written by hand (see
`docs/data-sources.md` for the field shapes per log source). No external dataset is
redistributed. The references below are the public documentation and reference material
used for event field names and shapes; no rows were copied from them.

| Log source | Reference used for field names / event shapes | Licence / terms |
|---|---|---|
| Windows Sysmon process_creation, registry_set, network_connection, image_load, process_access | Microsoft Sysmon docs and Sysmon Event ID 1/3/7/10/12/13/14 field names; ATT&CK technique pages for T1059.001, T1197, T1218.*, T1003.001 | Documentation referenced only; fixtures are original synthetic JSONL |
| Windows Security EVTX (4624, 4625, 4648, 4662, 4720, 4728, 4732, 4738, 4768, 4769, 4771, 4698, 1102) | Microsoft Learn Windows Security event documentation | Documentation referenced only |
| Windows directory-service (5136) | Microsoft Learn Directory Service Changes event 5136 | Documentation referenced only |
| Linux auditd (`EXECVE`, `comm`, `a0`–`a3`) | `auditctl(8)` and Linux audit subsystem documentation; roadmap example rule | Documentation referenced only |
| Zeek dns/http/conn/ssl | Zeek log format documentation (`dns.log`, `http.log`, `conn.log`, `ssl.log`) | Documentation referenced only |
| AWS CloudTrail | AWS CloudTrail record contents docs and example log entries; IAM/EC2/S3 API parameter names | Documentation referenced only |
| MITRE ATT&CK tactics and technique IDs | ATT&CK enterprise STIX data v20.2 via pySigma's ATT&CK cache (`~/.cache/pysigma/mitre_attack`) | CC BY 4.0 (ATT&CK); IDs cited as tags |

## Template for adding a real capture later

If a fixture is replaced or extended from a real capture (for example EVTX exported with
`evtx_dump`, auditd logs from a lab container, or a public CloudTrail sample), add a row
here with: source URL, licence, download date, how it was trimmed/sanitised, and the
fixture paths it feeds. Keep committed files small (5–20 events per fixture) and never
commit `.evtx` binaries or unsanitised hostnames/users/IPs.
