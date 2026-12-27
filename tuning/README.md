# False-positive tuning log

Every observed or plausible false positive gets an entry in `false-positives.yaml`.
A closing entry must either point at a commit that narrowed the rule and added a
negative fixture, or document an accepted risk with a reason. Tuning never deletes the
detection for an entire technique; narrow on `ParentImage`, `User`, a benign
`CommandLine` flag or a suspicious-domain allow-list instead.

`tests/test_tuning_refs.py` checks that each entry's `rule_id` matches the rule file,
that closed entries reference an existing negative fixture, and that the YAML parses.

| ID | Rule | False positive | Root cause | Fix | Commit |
|----|------|----------------|------------|-----|--------|
| fp-0001 | certutil download | `-verifystatus` CRL check | benign admin tool | filter on `-verifystatus` | ad54d78 |
| fp-0002 | PowerShell encoded command | SCCM/Intune agent encoded script | management tooling | filter parent+SYSTEM, user-launched still alerts | ad54d78 |
| fp-0003 | Zeek DNS long subdomain | long CDN hostname | benign infrastructure | filter known CDN suffix | ad54d78 |
| fp-0004 | AWS console login without MFA | break-glass root login | expected environment | accepted risk (root should not be MFA-less in prod) | n/a |
| fp-0005 | AWS Secrets Manager retrieval | app startup secret fetch | expected application | threshold documented in the rule, no narrowing | n/a |
