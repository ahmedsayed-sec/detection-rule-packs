# Active Directory (Windows Security log)

Detections for account attacks and directory abuse from domain controller Security event logs: logon brute force (4625/4624), account creation (4720), privileged group changes (4728/4732/4756), RC4 Kerberos tickets (4769) and replication-rights abuse (4662, DCSync). Requires Security auditing on DCs; 4662 additionally needs SACLs on the domain root.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Account Logon Brute Force: Repeated Failed Logons Against One Account | medium | T1110.001 | `01_logon_bruteforce.yml` |
| 2 | Domain Logon Succeeded Shortly After Repeated Failures | high | T1110, T1078 | `02_logon_success_after_failures.yml` |
| 3 | Domain User Account Created | low | T1136.002 | `03_domain_user_created.yml` |
| 4 | Member Added to a Privileged Group | high | T1098 | `04_privileged_group_member_added.yml` |
| 5 | Kerberos Service Ticket Requested With RC4 Encryption (Possible Kerberoasting) | medium | T1558.003 | `05_kerberos_rc4_ticket.yml` |
| 6 | Directory Replication Rights Used by a Non-DC Account (Possible DCSync) | critical | T1003.006 | `06_dcsync_replication_rights.yml` |

## Rule details

### 1. Account Logon Brute Force: Repeated Failed Logons Against One Account

Ten or more failed logons (event 4625) against one account from one source within five minutes. Sub-status 0xC000006A means a bad password, 0xC0000064 a non-existent user (guessing).

- **Severity:** medium
- **ATT&CK:** T1110.001
- **Data required:** DC Security log, Audit Logon subcategory (success and failure)
- **Threshold:** `{"count": 10, "window": "5m", "by": "TargetUserName + IpAddress"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Service account with a stale password after a password change; User locked out of a mapped drive or phone that keeps retrying
- **Triage:**
  1. Group the failures by SubStatus: 0xC000006A is wrong password on a real account, 0xC0000064 is username guessing.
  2. Check whether the source is internal, a VPN pool or external.
  3. Look for a 4624 from the same source and account shortly after the failures (see logon_success_after_failures).
  4. If a lockout policy fired, treat repeated lockouts of the same account as an incident, not noise.

```spl
index=windows EventCode=4625
| bin _time span=5m
| stats count values(Sub_Status) as reasons by _time Target_User_Name Ip_Address host
| where count>=10
| sort -count
```

### 2. Domain Logon Succeeded Shortly After Repeated Failures

A successful network or remote-interactive logon (4624, type 3 or 10) from a source that produced several 4625 failures for the same account in the preceding 10 minutes. Possible successful brute force or password spray hit.

- **Severity:** high
- **ATT&CK:** T1110, T1078
- **Data required:** DC Security log, Audit Logon subcategory
- **Threshold:** `{"count": 1, "window": "10m", "by": "TargetUserName + IpAddress", "note": "needs a join with prior 4625 failures; see SPL"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** User who mistyped a new password a few times before getting it right
- **Triage:**
  1. Confirm with the account owner that the logon was them.
  2. Check the logon type and source: type 3 is network (SMB, IIS), type 10 is RDP.
  3. Review what the session touched: group membership changes, new accounts, unusual processes on the target host.
  4. If not the owner, disable the account, revoke sessions and reset the password; check for the same password on other accounts.

```spl
index=windows (EventCode=4625 OR EventCode=4624)
| eval outcome=if(EventCode=4625,"fail","ok")
| sort 0 Target_User_Name Ip_Address _time
| streamstats time_window=10m count(eval(outcome="fail")) as prior_fail by Target_User_Name Ip_Address
| where outcome="ok" AND prior_fail>=5 AND Logon_Type IN (3,10)
| table _time host Target_User_Name Ip_Address Logon_Type prior_fail
```

### 3. Domain User Account Created

A new domain user was created (event 4720). Attackers create accounts for persistence; the signal is the who and when, not the act itself.

- **Severity:** low
- **ATT&CK:** T1136.002
- **Data required:** DC Security log, Audit User Account Management subcategory
- **False positives:** Helpdesk or IAM provisioning during business hours; Automated joiners-movers-leavers tooling
- **Triage:**
  1. Match against a provisioning ticket or change request for the new account name.
  2. Check the creator (SubjectUserName): an unexpected creator, or creation outside business hours, is the interesting case.
  3. Review the new account's group memberships and any 4728/4732/4756 events that follow within the hour.
  4. Watch for follow-on password set (4724) by the same creator.

```spl
index=windows EventCode=4720
| eval created_user=coalesce(New_Account_Name, Target_User_Name)
| table _time host Subject_User_Name created_user
| sort -_time
```

### 4. Member Added to a Privileged Group

An account was added to Domain Admins, Enterprise Admins, Schema Admins or the built-in Administrators group (events 4728 global, 4732 local, 4756 universal). A classic persistence and privilege-escalation move.

- **Severity:** high
- **ATT&CK:** T1098
- **Data required:** DC Security log, Audit Security Group Management subcategory
- **False positives:** Approved admin onboarding or PAM/just-in-time elevation tooling; Group policy driven membership management
- **Triage:**
  1. Confirm a change request exists for the added member and the group.
  2. Check who added them (SubjectUserName) and whether that account itself should have that right.
  3. Review the added account: when was it created (4720), from where does it log on.
  4. If unauthorised: remove the member, reset its credentials and review actions taken while it was privileged.

```spl
index=windows EventCode IN (4728,4732,4756) ("Domain Admins" OR "Enterprise Admins" OR "Schema Admins" OR "Administrators")
| eval grp=coalesce(Group_Name, Target_User_Name)
| table _time host Subject_User_Name Member_Name grp
| sort -_time
```

### 5. Kerberos Service Ticket Requested With RC4 Encryption (Possible Kerberoasting)

A Kerberos service ticket (event 4769) was issued with RC4 encryption (0x17) instead of AES. Kerberoasting tools request RC4 because it is faster to crack. Machine accounts are excluded.

- **Severity:** medium
- **ATT&CK:** T1558.003
- **Data required:** DC Security log, Audit Kerberos Service Ticket Operations subcategory
- **False positives:** Legacy applications that genuinely only support RC4; Old service accounts never re-keyed for AES
- **Triage:**
  1. Look up the service account (ServiceName): does it legitimately need RC4, or is AES enabled for it.
  2. Check the requesting account and host for other 4769 bursts across many distinct SPNs in a short window (roasting behaviour).
  3. If malicious: reset the service account password twice, review the requesting host, and hunt for the cracked password being replayed.

```spl
index=windows EventCode=4769 Ticket_Encryption_Type=0x17 NOT Service_Name="*$"
| stats count dc(Service_Name) as spns values(Service_Name) as spn_list by Account_Name Client_Address
| where spns>=3
| sort -spns
```

### 6. Directory Replication Rights Used by a Non-DC Account (Possible DCSync)

An account that is not a domain controller computer account used replication rights (event 4662 with the Get-Changes GUIDs) on the domain object. This is the DCSync pattern: dumping password hashes over the replication protocol.

- **Severity:** critical
- **ATT&CK:** T1003.006
- **Data required:** DC Security log, Audit Directory Service Access subcategory; SACL on the domain root object auditing the replication extended rights
- **False positives:** Azure AD Connect sync account (legitimately holds replication rights - allowlist it); DC promotion/demotion and authorised replication monitoring tools
- **Triage:**
  1. Treat as critical until explained: check the SubjectUserName against an allowlist of expected replication accounts (AAD Connect, DCs, monitoring).
  2. Confirm the source host is not a DC. A workstation or member server replicating is almost never legitimate.
  3. If confirmed DCSync: assume all domain credentials compromised, start the forest recovery playbook, and krbtgt gets reset twice.

```spl
index=windows EventCode=4662 ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" OR "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" OR "89e95b76-444d-4c62-991a-0facbeda640c") NOT Subject_User_Name="*$"
| table _time host Subject_User_Name Subject_Domain_Name Object_Name Properties
| sort -_time
```
