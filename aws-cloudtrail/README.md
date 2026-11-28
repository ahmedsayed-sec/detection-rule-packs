# AWS CloudTrail management events

Detections for AWS CloudTrail management-plane logs: root account use, log tampering, privilege-granting IAM changes, security groups opened to the world, console logins without MFA and access keys created for other users. Field names follow the CloudTrail JSON structure flattened (eventName, userIdentity.type, sourceIPAddress, requestParameters) - if you ingest via a SIEM app, map to its field aliases. Assumes CloudTrail is enabled in all regions; these rules are blind otherwise.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | AWS Root Account Used | high | T1078 | `01_root_account_usage.yml` |
| 2 | CloudTrail Logging Stopped, Deleted or Weakened | critical | T1562.008 | `02_cloudtrail_tampering.yml` |
| 3 | Admin-Level IAM Policy Attached to a User or Role | high | T1098 | `03_iam_admin_policy_attach.yml` |
| 4 | Security Group Rule Opened to 0.0.0.0/0 | medium | T1562.007 | `04_security_group_open_to_world.yml` |
| 5 | AWS Console Login Without MFA | medium | T1078 | `05_console_login_without_mfa.yml` |
| 6 | Access Key Created for a Different IAM User | high | T1098.001 | `06_access_key_for_another_user.yml` |

## Rule details

### 1. AWS Root Account Used

Any API call made by the account root user. Root should be locked away behind MFA and never used day to day; every use is either a break-glass event or a problem.

- **Severity:** high
- **ATT&CK:** T1078
- **Data required:** CloudTrail management events with userIdentity detail
- **False positives:** Genuine break-glass use (should be rare, ticketed and followed by key rotation); Billing tasks that still require root (move these to delegated billing)
- **Triage:**
  1. Identify what the session did: read-only console checks are one thing, IAM or billing changes are another.
  2. Confirm with the account owner whether they used root; if not, rotate root credentials and MFA immediately.
  3. Check the source IP and user agent against the account owner's normal access.

```spl
index=aws sourcetype=aws:cloudtrail "userIdentity.type"=Root
| table _time eventName sourceIPAddress userAgent
| sort -_time
```

### 2. CloudTrail Logging Stopped, Deleted or Weakened

StopLogging, DeleteTrail, or UpdateTrail (which can narrow what is logged). Attackers blind the recorder before they act; this event should page someone at any hour.

- **Severity:** critical
- **ATT&CK:** T1562.008
- **Data required:** CloudTrail management events (ironic, but the tampering call itself is logged)
- **False positives:** Infrastructure-as-code pipelines that legitimately manage trails (pin to known roles and regions); Account decommissioning
- **Triage:**
  1. Re-enable logging first, investigate second; every minute blind is a gift to the attacker.
  2. Check what the same identity did in the minutes before the tampering call.
  3. Review other regions: tampering is often tried region by region.

```spl
index=aws sourcetype=aws:cloudtrail (eventName=StopLogging OR eventName=DeleteTrail OR eventName=UpdateTrail)
| table _time userIdentity.arn awsRegion eventName sourceIPAddress
| sort -_time
```

### 3. Admin-Level IAM Policy Attached to a User or Role

AdministratorAccess attached to a user or role. The standard privilege-escalation and persistence move after initial access. Inline PutUserPolicy/PutRolePolicy documents granting *:* are covered by reviewing those event names in triage.

- **Severity:** high
- **ATT&CK:** T1098
- **Data required:** CloudTrail IAM events with requestParameters captured
- **False positives:** Break-glass admin provisioning (ticketed, temporary, removed after); New account bootstrap by IaC (pin to the pipeline role)
- **Triage:**
  1. Identify who made the change and whether it was them; check their session's source IP.
  2. Review what the newly privileged identity did next: key creation, role assumption, new resources.
  3. Revert the attachment if not explicitly approved, then hunt for use of the privilege.

```spl
index=aws sourcetype=aws:cloudtrail (eventName=AttachUserPolicy OR eventName=AttachRolePolicy OR eventName=PutUserPolicy)
| search requestParameters="*AdministratorAccess*"
| table _time userIdentity.arn eventName requestParameters.policyArn sourceIPAddress
| sort -_time
```

### 4. Security Group Rule Opened to 0.0.0.0/0

An inbound security-group rule allowing the whole internet, especially on admin ports (22, 3389, database ports). Often convenience during debugging; also the classic exposure an attacker adds for themselves.

- **Severity:** medium
- **ATT&CK:** T1562.007
- **Data required:** CloudTrail EC2 events with requestParameters
- **False positives:** Deliberate public services on 80/443 (allowlist those exact port+group pairs); Temporary debugging that forgets to revert (the rule exists to catch exactly this)
- **Triage:**
  1. Check which ports were opened: 22/3389/1433/3306/27017 to the world is an incident, not a ticket.
  2. Identify the instance behind the security group and check its flow logs for connections since the change.
  3. Confirm with the change owner; revert if unapproved and review the identity's other actions.

```spl
index=aws sourcetype=aws:cloudtrail eventName=AuthorizeSecurityGroupIngress requestParameters="*0.0.0.0/0*"
| table _time userIdentity.arn requestParameters.groupId sourceIPAddress
| sort -_time
```

### 5. AWS Console Login Without MFA

A successful ConsoleLogin where MFA was not used. Stolen long-term credentials work exactly like this; every IAM user should be behind MFA so this list should be empty.

- **Severity:** medium
- **ATT&CK:** T1078
- **Data required:** CloudTrail sign-in events with additionalEventData.MFAUsed
- **False positives:** Service accounts misconfigured for console use (convert them to roles); Newly created users before MFA enrolment (enforce at creation instead)
- **Triage:**
  1. Identify the user and confirm the login was them; check source IP against their normal access.
  2. If unexpected: disable the credentials, rotate access keys and review CloudTrail for that session.
  3. Enforce MFA with an SCP or identity-policy so this cannot recur.

```spl
index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin "additionalEventData.MFAUsed"=No responseElements.ConsoleLogin=Success
| table _time userIdentity.arn sourceIPAddress userAgent
| sort -_time
```

### 6. Access Key Created for a Different IAM User

CreateAccessKey where the caller and the target user differ. Giving yourself a key on someone else's account is the standard credential-persistence move after compromising any identity that can do it.

- **Severity:** high
- **ATT&CK:** T1098.001
- **Data required:** CloudTrail IAM events with both caller identity and requestParameters.userName
- **False positives:** Admin tooling provisioning keys for service users (should be rare; prefer roles); Helpdesk resetting a locked-out user's key (ticketed)
- **Triage:**
  1. Compare caller and target: a caller creating a key for a more privileged user is the attack pattern.
  2. Check whether the new key has been used (CloudTrail events with that access key ID).
  3. Delete the key if unapproved and review the caller identity for compromise.

```spl
index=aws sourcetype=aws:cloudtrail eventName=CreateAccessKey
| eval caller=mvindex(split('userIdentity.arn',"/"),-1)
| where caller!='requestParameters.userName'
| table _time 'userIdentity.arn' 'requestParameters.userName' sourceIPAddress
| sort -_time
```
