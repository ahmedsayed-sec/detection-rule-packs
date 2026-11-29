# SAP security audit log (NetWeaver / S/4HANA on SLES)

Detections for the SAP Security Audit Log on an ABAP system running on SLES: password guessing at the dialog, generic table reads over RFC, new users and authorization profile changes (including SAP_ALL), audit configuration tampering, debugging and field-content changes in production, bulk downloads and application server stops.

The rules key on the audit message ID, which is the one field every collection route preserves. Message IDs and their meanings here come from SAP's own audit event list (transaction SM19 / report RSAU_CONFIG defines them, SM20 / RSAU_READ_LOG reads them): AU1 logon successful, AU2 logon failed, AU5 RFC/CPIC logon successful, AU6 RFC/CPIC logon failed, AU7 user created, AU9 user locked, AUB authorizations for a user changed, AUD user master record changed, AUE audit configuration changed, AUI audit slot inactive, AUJ active status changed, AUY download of bytes to a file, CUZ generic table access by RFC, DU9 generic table access call, CUM/CUK/CUL debugger and field-content events, AUG/AUH application server started/stopped, FU0 audit log medium changed. Confirm the set against your release: SAP adds and retires IDs between releases, and `RSAU_INFO_SYAG` (note 1970644) prints the definition list for the system you are on.

Field names depend entirely on the collector. The audit file itself is fixed-width; a CCMS or syslog forwarder usually emits key=value; the Splunk add-ons for SAP produce their own field names. The rules assume a record with `message_id`, `user`, `client`, `terminal`, `message_text` and `severity` - map those to whatever your pipeline calls them. The audit log also has to be configured: SM19 static and dynamic profiles decide which events are recorded at all, and a profile that leaves a class inactive produces nothing for these rules to read. The SPL has not been run against a live system.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | SAP Logon Failure Burst | medium | T1110.001 | `01_logon_failure_burst.yml` |
| 2 | Generic Table Access over RFC | high | T1213 | `02_rfc_generic_table_access.yml` |
| 3 | SAP User Created | high | T1136 | `03_user_created.yml` |
| 4 | SAP Authorizations or Profile Assignment Changed | high | T1098 | `04_authorization_profile_change.yml` |
| 5 | SAP Audit Configuration Changed or Slot Deactivated | critical | T1562.001 | `05_audit_config_changed.yml` |
| 6 | ABAP Debugger or Field Content Change in Production | critical | T1565.001 | `06_debugger_field_change.yml` |
| 7 | Large Download from SAP to a Local File | medium | T1048 | `07_bulk_download.yml` |
| 8 | Application Server Stopped | high | T1489 | `08_app_server_stopped.yml` |

## Rule details

### 1. SAP Logon Failure Burst

Repeated failed dialog logons for one user or from one terminal. SAP locks an account after a configured number of failures, which limits the damage, but a spray across many users stays under that per-user limit and only shows up as a pattern of AU2 events. BU1 (password check failed) and AUO (logon failed, older releases) carry the same signal on different releases.

- **Severity:** medium
- **ATT&CK:** T1110.001
- **Data required:** SAP Security Audit Log with the dialog logon class (AU1/AU2) active in SM19; message_id, user, client, terminal, message_text, severity
- **Threshold:** `{"count": 10, "group_by": "terminal", "timeframe": "5m"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** User with a stale password saved in a GUI shortcut (one user, one terminal, slow rate); Interface account whose password was changed without updating the RFC destination (shows up as AU6, not AU2)
- **Triage:**
  1. Count distinct users per terminal: many users from one address is a spray, one user repeatedly is a person with the wrong password.
  2. Check for an AU1 (successful logon) for any targeted user right after the failures.
  3. If a user did get in after the failures, treat the password as compromised and reset it.

```spl
index=sap sourcetype=sap:audit message_id=AU2 OR message_id=AUO OR message_id=BU1
| stats count dc(user) as users values(user) as attempted by terminal
| where count>=10
| sort -count
```

### 2. Generic Table Access over RFC

A generic table read over RFC - the RFC_READ_TABLE pattern. It lets a caller read any table the account is authorized for, which is how a lot of SAP data extraction happens, both legitimately (interface jobs) and not. CUZ records the generic access by RFC, DU9 the generic table access call with its authorization check result.

- **Severity:** high
- **ATT&CK:** T1213
- **Data required:** SAP Security Audit Log with the RFC function call class active; message_id, user, terminal, message_text (names the table), client
- **False positives:** Interface and reporting jobs that read tables over RFC by design (allowlist the RFC user and the source host); Third-party tools (GRC, archiving, monitoring) that use generic table reads
- **Triage:**
  1. Identify the RFC user and the calling host: a dialog user reading tables over RFC is unusual, a dedicated interface user is not.
  2. Read the table name in message_text: payroll, bank details and user master tables are the ones that matter.
  3. Check the volume and whether the same account read tables it has no business reading.

```spl
index=sap sourcetype=sap:audit (message_id=CUZ OR message_id=DU9)
| table _time user client terminal message_text
| sort -_time
```

### 3. SAP User Created

A new user master record (AU7). Routine in a system with a joiner process, and the second half of a persistence step when it is not: an account created outside the ticket queue, with a type that allows dialog logon and a profile nobody recognises, outlives the cleanup of whatever got the attacker in.

- **Severity:** high
- **ATT&CK:** T1136
- **Data required:** SAP Security Audit Log with the user master record change class active; message_id, user (the created account), message_text, the acting user in the same record
- **False positives:** HR-driven joiner automation (pin to the provisioning account and the batch window); Project or contractor onboarding done in bulk
- **Triage:**
  1. Identify who created the account and whether it is in the ticket queue.
  2. Check the account's user type and profiles: a dialog user with SAP_ALL created by a non-basis account is the case to stop.
  3. Lock the account if unapproved, then check what it did and who created it.

```spl
index=sap sourcetype=sap:audit message_id=AU7
| table _time user client terminal message_text
| sort -_time
```

### 4. SAP Authorizations or Profile Assignment Changed

A change to a user's authorizations or profile assignment (AUB, AUT, AUU), which is where SAP_ALL and SAP_NEW get handed out. SAP_ALL is every authorization in the system; granting it turns any account into a full administrator. This is the SAP equivalent of adding a user to Domain Admins, and it is the step an attacker with SU01 access takes to make their access durable.

- **Severity:** high
- **ATT&CK:** T1098
- **Data required:** SAP Security Audit Log with the user master record change class active; message_id, user, message_text (names the profile), terminal, the acting user
- **False positives:** Basis team role refresh after a release (bulk, from the basis account, in the change window); Emergency access process that grants a profile for a defined period (should be ticketed and revoked)
- **Triage:**
  1. Read message_text for SAP_ALL, SAP_NEW or a role that carries them; a grant of either to a dialog user needs an explanation.
  2. Identify the acting account and the host it came from.
  3. Remove the assignment if unapproved, then check the account's activity since the change.

```spl
index=sap sourcetype=sap:audit (message_id=AUB OR message_id=AUT OR message_id=AUU)
| table _time user client terminal message_text
| sort -_time
```

### 5. SAP Audit Configuration Changed or Slot Deactivated

A change to the Security Audit Log configuration: the audit profile edited (AUE), a filter slot deactivated (AUI), the active status changed (AUJ), or the audit medium switched (FU0). This is the SAP form of turning off the camera. It is occasionally done by a basis administrator during troubleshooting, which is why the change record is the first thing to check.

- **Severity:** critical
- **ATT&CK:** T1562.001
- **Data required:** SAP Security Audit Log, system/housekeeping class (these events are recorded regardless of the class settings in most releases); message_id, user, terminal, message_text
- **False positives:** Planned audit profile change by the security team (change-ticketed); Release upgrade that resets the profile (should be followed by a re-import)
- **Triage:**
  1. Re-activate the profile first, then investigate: a system with the audit log off has no history afterwards.
  2. Check what the same account did in the 30 minutes before the change.
  3. Compare with the change record; a deactivation with no matching re-activation is the pattern that matters.

```spl
index=sap sourcetype=sap:audit (message_id=AUE OR message_id=AUI OR message_id=AUJ OR message_id=FU0)
| table _time user client terminal message_text
| sort -_time
```

### 6. ABAP Debugger or Field Content Change in Production

Debugging activity and field-content changes recorded by the audit log: CUM (jump to the ABAP debugger), CUK (C debugging activated), CUL (field content changed), CUN/CUO/CUP (process stopped from the debugger, explicit commit or rollback, non-exclusive debugging session). The debugger lets a user change program variables at runtime, which is how application controls get bypassed - the classic case being a payment run with altered bank details.

- **Severity:** critical
- **ATT&CK:** T1565.001
- **Data required:** SAP Security Audit Log with the corresponding events activated in the profile; message_id, user, client, terminal, message_text (names the program, line and field)
- **False positives:** Developer debugging in the development client (these should not appear in production at all); Basis troubleshooting during an incident, with the debugger in a system copy
- **Triage:**
  1. Check the client: debugging in a production client is the finding, debugging in development is not.
  2. Read message_text for the program and field: a change to a bank, vendor or amount field is a fraud signal.
  3. Identify the user, then pull the business documents touched in that session from the application log.

```spl
index=sap sourcetype=sap:audit (message_id=CUM OR message_id=CUK OR message_id=CUL OR message_id=CUN OR message_id=CUO OR message_id=CUP)
| table _time user client terminal message_text
| sort -_time
```

### 7. Large Download from SAP to a Local File

AUY records a download of data to a file, with the byte count. Downloads are normal in a business system; the size is what makes this worth a look. A user pulling tens of megabytes of table data out of a production client is either doing their job with an unusually bad tool, or taking the data.

- **Severity:** medium
- **ATT&CK:** T1048
- **Data required:** SAP Security Audit Log with download events activated (AUY); message_id, user, message_text (byte count and file name), terminal
- **Threshold:** `{"bytes_gte": 50000000, "group_by": "user", "timeframe": "1h"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Month-end reporting extracts by the finance team (identify the users and the report, then allowlist); Interface job that writes an extract file every night (pin to the batch user)
- **Triage:**
  1. Read the byte count and the report name; a report that dumps a whole table is different from an invoice list.
  2. Check whether the user's normal pattern includes downloads of that size, and whether the terminal is their usual one.
  3. If it is not their pattern, ask them; a departure or a resignation in the same week changes the read on this.

```spl
index=sap sourcetype=sap:audit message_id=AUY
| rex field=message_text "Download (?<bytes>\d+) Bytes"
| where bytes>=50000000
| table _time user client terminal bytes message_text
| sort -bytes
```

### 8. Application Server Stopped

An application server instance stopped (AUH) or started (AUG). A stop during business hours is either a change, a crash, or someone taking the system down. The audit log records the event itself, so it is worth an alert even when the root cause turns out to be mundane.

- **Severity:** high
- **ATT&CK:** T1489
- **Data required:** SAP Security Audit Log, system/housekeeping class; message_id, user, message_text, host
- **False positives:** Planned restart in a maintenance window (compare with the change calendar); Crash or out-of-memory kill recorded after the fact
- **Triage:**
  1. Check the change calendar and whether the stop was planned.
  2. If unplanned, check the system log (SM21) and the OS log on the SLES host for the reason.
  3. A stop immediately after an audit configuration change is worth treating as deliberate.

```spl
index=sap sourcetype=sap:audit (message_id=AUG OR message_id=AUH)
| table _time user host message_text
| sort -_time
```
