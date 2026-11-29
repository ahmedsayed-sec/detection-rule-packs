# detection-rule-packs

A growing library of detection rules organised by log source. Each pack is a folder; each rule is a Sigma-format YAML file with extra fields for what an analyst needs: data requirements, ATT&CK mapping, false positives, triage steps, severity and a native Splunk SPL version.

The coverage view across all packs (including my other rule repos) is in [detection-coverage-matrix](https://github.com/ahmedsayed-sec/detection-coverage-matrix).

**Status: lab work.** The rules are written from public documentation and checked against small sample events in `samples.jsonl`. They have not been tuned on production data, so expect to adjust fields, thresholds and allowlists for your environment.

## Packs

| Pack | Log source | Rules |
|------|-----------|-------|
| [linux-auth-syslog](linux-auth-syslog/) | SSH, sudo, auditd on Linux (RHEL, SLES, Ubuntu) | 8 |
| [fortinet-network](fortinet-network/) | FortiGate traffic, UTM and event logs | 8 |
| [nginx-web](nginx-web/) | nginx and Apache access logs | 10 |
| [active-directory](active-directory/) | AD Security event log: logons (4624/4625), account and group changes (4720/4728), Kerberos (4769), replication (4662) | 6 |
| [dns](dns/) | DNS query logs: NXDOMAIN bursts, tunnelling patterns, zone transfer, high-risk TLDs | 6 |
| [proxy](proxy/) | Web proxy / SWG logs: tool downloads, direct-to-IP, CONNECT tunnels, POST exfil, user agents | 6 |
| [email-gateway](email-gateway/) | Secure email gateway logs: malicious attachments, BEC reply-to, DMARC fail, URL clicks, campaign bursts | 6 |
| [vpn-remote-access](vpn-remote-access/) | VPN / remote access: auth bursts, unexpected countries, concurrent sessions, admin logins, MFA fatigue | 6 |
| [aws-cloudtrail](aws-cloudtrail/) | AWS CloudTrail: root use, log tampering, IAM privilege grants, open security groups, key persistence | 6 |
| [azure-cloud](azure-cloud/) | Microsoft Azure and Entra ID: sign-in logs, Entra audit logs, Azure Activity log | 8 |
| [gcp-audit](gcp-audit/) | Google Cloud audit logs: sink tampering, SA keys, IAM owner grants, public buckets, firewall rules | 7 |
| [database](database/) | Database audit logs: SQL Server error log and audit statements, Oracle unified audit trail | 8 |
| [sysmon](sysmon/) | Sysmon: LSASS access, Office spawning shells, service ImagePath writes, WMI subscriptions, long DNS, injection | 8 |
| [kubernetes-containers](kubernetes-containers/) | Kubernetes API audit log: secret reads, exec, privileged pods, hostPath, cluster-admin bindings, tokens | 8 |
| [sap-security](sap-security/) | SAP Security Audit Log on SLES: logon failures, generic RFC table reads, user and profile changes, audit tampering, debugger use | 8 |

Every log source on the original roadmap now has a first-pass pack. Next: deepening the thin ones (proxy and vpn at 4 techniques each) and adding the log sources that are still missing, starting with cloud identity providers and network flow data.

Related repos: [splunk-detection-rules](https://github.com/ahmedsayed-sec/splunk-detection-rules) (Windows-focused SPL), [sigma-rules-windows](https://github.com/ahmedsayed-sec/sigma-rules-windows).

## Rule format

```yaml
title: ...
id: <uuid>
status: experimental
description: ...
tags: [attack.<tactic>, attack.tNNNN]
logsource: {...}
detection: {...}          # standard Sigma
falsepositives: [...]
level: medium
x_threshold: {...}        # only for count-based rules, see below
x_data_sources: [...]     # what must be logging for this rule to work
x_triage: [...]           # first steps for the analyst
x_splunk_spl: |           # native Splunk version
```

For count-based rules (brute force, scans, bursts) the Sigma `detection` block matches the single event being counted, and the threshold and window are in `x_threshold` and implemented in the SPL. Sigma's own aggregation syntax is deprecated, so I did not use it. The test runner checks the single-event match only. The SPL itself has not been run against a live Splunk.

## Checks

```bash
pip install pyyaml
python run_tests.py      # structure check + every rule against its positive and negative sample
python build_matrix.py   # regenerate COVERAGE.md and coverage.csv
```

`run_tests.py` uses a small Sigma-subset evaluator (contains, startswith, endswith, all, re, keyword lists, and/or/not, `1 of x*`). It is for these sample tests. Use sigma-cli and your SIEM for real conversion and validation.

## License

MIT
