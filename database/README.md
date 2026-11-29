# Database audit logs (Microsoft SQL Server, Oracle)

Detections for database audit trails: password guessing against SQL logins, command execution through xp_cmdshell, sysadmin and DBA grants, backup and audit-trail tampering, and new accounts created on the database itself.

Two collection routes are assumed. For Microsoft SQL Server: the error log (`Login failed for user`), SQL Server Audit with `statement` in the audit file, or Extended Events - all three end up in the SIEM as text with the statement or message inline. For Oracle: the unified audit trail (`UNIFIED_AUDIT_TRAIL`: `ACTION_NAME`, `DBUSERNAME`, `OS_USERNAME`, `USERHOST`, `RETURN_CODE`, `SYSTEM_PRIVILEGE_USED`) shipped to syslog, or the classic `AUD$` format written to the OS audit trail (`USERID`, `ACTION`, `RETURNCODE`, `OBJ$NAME`). The rules match on the statement text and the action name, which are present whichever route you use; field names differ per collector, so expect to map them. Database audit is only as good as what is turned on: Oracle needs unified auditing enabled and an audit policy that covers these actions, and SQL Server needs an audit specification that captures the statements. Without that, several of these rules have nothing to read. The SPL has not been run against a live SIEM.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | SQL Server Login Failure Burst | medium | T1110.001 | `01_mssql_login_failure_burst.yml` |
| 2 | SQL Server xp_cmdshell Used or Enabled | critical | T1059 | `02_mssql_xp_cmdshell.yml` |
| 3 | Login Added to sysadmin Role | high | T1098 | `03_mssql_sysadmin_grant.yml` |
| 4 | Database Dropped or Backups Deleted | critical | T1485 | `04_mssql_data_destruction.yml` |
| 5 | Oracle Login Failure Burst (ORA-01017) | medium | T1110.001 | `05_oracle_login_failure_burst.yml` |
| 6 | Oracle DBA or SYSDBA Privilege Granted | high | T1098 | `06_oracle_dba_grant.yml` |
| 7 | Oracle Auditing Disabled or Audit Policy Dropped | critical | T1562.001 | `07_oracle_audit_tampering.yml` |
| 8 | New Oracle Database Account Created | medium | T1136 | `08_oracle_user_created.yml` |

## Rule details

### 1. SQL Server Login Failure Burst

A run of failed SQL Server logins from one client address. SQL logins have no lockout by default, so a password guessing run against the `sa` account or an application login can go on indefinitely and only shows up as a line of 18456 errors in the error log. Watch the client address: a burst from a web server's own address is usually an application with a stale password, a burst from anywhere else is someone guessing.

- **Severity:** medium
- **ATT&CK:** T1110.001
- **Data required:** SQL Server error log shipped to the SIEM, or SQL Server Audit capturing failed logins; message (contains the reason and [CLIENT: x.x.x.x]), EventID 18456
- **Threshold:** `{"count": 10, "group_by": "client_ip", "timeframe": "5m"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Application with an expired password retrying in a loop (one account, one client, every few seconds); Backup or monitoring tool left with old credentials
- **Triage:**
  1. Count distinct logins and clients: one login from one client is a config problem, many logins or many clients is an attack.
  2. Check whether any attempt succeeded after the failures: search for a successful login from the same client.
  3. Lock the targeted login out of the network path, and confirm the account is still needed.

```spl
index=mssql sourcetype=mssql:errorlog "Login failed for user"
| rex field=_raw "\[CLIENT: (?<client_ip>[0-9a-fA-F\.:]+)\]"
| stats count values(login) as logins by client_ip
| where count>=10
| sort -count
```

### 2. SQL Server xp_cmdshell Used or Enabled

xp_cmdshell runs an operating system command as the SQL Server service account, so a query becomes a shell. It is disabled by default and should stay that way; either enabling it or calling it means someone has command execution on the database host through SQL. This is a common step after a SQL injection or a weak `sa` password.

- **Severity:** critical
- **ATT&CK:** T1059
- **Data required:** SQL Server Audit with statement auditing, or Extended Events on sql_statement_completed; statement (the batch text), database_name, server_principal_name, client_ip
- **False positives:** Legacy maintenance jobs that still shell out (identify them, then move them to SQL Agent jobs or an external scheduler); DBA troubleshooting during an incident (ticketed)
- **Triage:**
  1. Read the command: `whoami`, `net user`, `certutil` or a download is an intrusion, not maintenance.
  2. Identify the login and client address that ran it, and check what else that login did in the session.
  3. Disable xp_cmdshell again, then check whether the service account has rights it should not (local admin, domain user).

```spl
index=mssql sourcetype=mssql:audit "xp_cmdshell"
| table _time server_principal_name client_ip database_name statement
| sort -_time
```

### 3. Login Added to sysadmin Role

A login added to the sysadmin fixed server role. sysadmin bypasses every permission check in the instance, including auditing controls, so it is the persistence move of choice for anyone who has already got a login with enough rights. Legitimate changes are rare and usually part of a documented build.

- **Severity:** high
- **ATT&CK:** T1098
- **Data required:** SQL Server Audit with statement auditing on server role changes; statement, server_principal_name, client_ip, session_server_principal_name
- **False positives:** Build automation that provisions DBAs (pin to the build account and the change window); Break-glass DBA access during an incident (ticketed)
- **Triage:**
  1. Identify the login that was granted sysadmin and the login that granted it.
  2. Check what the new sysadmin login did next: xp_cmdshell, linked servers, backup to a share.
  3. Remove the membership if it was not approved, then review that actor's other statements.

```spl
index=mssql sourcetype=mssql:audit ("ALTER SERVER ROLE sysadmin ADD MEMBER" OR "sp_addsrvrolemember")
| table _time server_principal_name session_server_principal_name client_ip statement
| sort -_time
```

### 4. Database Dropped or Backups Deleted

DROP DATABASE, or xp_delete_file pointed at backup files. This is what database ransomware and a destructive insider look like before the ransom note: the recoverable copies go first. Any occurrence outside a decommission is an incident.

- **Severity:** critical
- **ATT&CK:** T1485
- **Data required:** SQL Server Audit with statement auditing, or Extended Events; statement, server_principal_name, client_ip, database_name
- **False positives:** Decommissioning a database (change-ticketed, and usually preceded by a backup); Retention job that deletes old backup files on a schedule (pin to the job's service account and path)
- **Triage:**
  1. Identify the login, client and target database; confirm against the change calendar before assuming malice.
  2. Check for a recent backup that is still intact and test that it restores.
  3. Preserve the audit records for the session: a destructive actor usually deletes evidence next.

```spl
index=mssql sourcetype=mssql:audit ("DROP DATABASE" OR "xp_delete_file")
| table _time server_principal_name client_ip statement
| sort -_time
```

### 5. Oracle Login Failure Burst (ORA-01017)

Repeated ORA-01017 invalid username/password errors for one database from one host. Oracle accounts with a default profile lock after ten failures, but profiles are often changed to unlimited, and service accounts are commonly exempt. A burst from a host that is not an application server is password guessing.

- **Severity:** medium
- **ATT&CK:** T1110.001
- **Data required:** Oracle unified audit trail shipped to syslog, or the listener log (which records ORA-01017 for failed authentications); DBUSERNAME or USERID, USERHOST, RETURN_CODE, message text
- **Threshold:** `{"count": 10, "group_by": "USERHOST", "timeframe": "5m"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Application server with an expired password (one user, one host, steady rate); Connection pool retrying after a failover
- **Triage:**
  1. Count failures per user and per host; a spread across many users from one host is a spray.
  2. Check for a success from the same host after the failures.
  3. Confirm the account is not a default one (scott, system, dbsnmp) exposed to the network.

```spl
index=oracle sourcetype=oracle:audit "ORA-01017"
| rex field=_raw "USERHOST:\[(?<host_idx>\d+)\] \"(?<userhost>[^\"]+)\""
| stats count by userhost DBUSERNAME
| where count>=10
| sort -count
```

### 6. Oracle DBA or SYSDBA Privilege Granted

A GRANT of the DBA role, or of SYSDBA/SYSOPER, to a database account. DBA can read every schema, change auditing and create accounts, so this is the equivalent of handing over the instance. On a well-run database these grants come from a build process, not from an interactive session.

- **Severity:** high
- **ATT&CK:** T1098
- **Data required:** Oracle unified audit trail with a policy covering GRANT, or the OS audit trail with ACTION 3 (GRANT); ACTION_NAME, DBUSERNAME, OS_USERNAME, USERHOST, statement or SQL_TEXT
- **False positives:** Standard build that grants DBA to an application owner account (pin to the build user and change window); DBA onboarding (ticketed, and usually from an admin workstation)
- **Triage:**
  1. Identify the grantee, the grantor and the host the grant came from.
  2. Check what the grantee did next: SELECT across schemas, data pump exports, new accounts.
  3. Revoke if unapproved, then review the grantor's session for other changes.

```spl
index=oracle sourcetype=oracle:audit ACTION_NAME=GRANT
| search statement="*DBA*" OR statement="*SYSDBA*" OR statement="*SYSOPER*"
| table _time DBUSERNAME OS_USERNAME USERHOST statement
| sort -_time
```

### 7. Oracle Auditing Disabled or Audit Policy Dropped

NOAUDIT, a changed AUDIT_TRAIL parameter, or a dropped audit policy. Turning auditing off is the first thing an attacker with DBA does, because it makes everything after it invisible. It is also occasionally done by a DBA chasing performance, which is why the triage starts with the change record rather than the incident bridge.

- **Severity:** critical
- **ATT&CK:** T1562.001
- **Data required:** Oracle unified audit trail, plus the alert log for AUDIT_TRAIL parameter changes; statement, DBUSERNAME, USERHOST, ACTION_NAME
- **False positives:** Planned audit policy change (change-ticketed; should be followed by a create or an enable); Performance tuning that disables a noisy policy (still worth a ticket)
- **Triage:**
  1. Re-enable auditing first, then investigate: without it the rest of the session is invisible.
  2. Check what the same account did in the 30 minutes before the change.
  3. Compare against the change record; a NOAUDIT followed by data access is the pattern that matters.

```spl
index=oracle sourcetype=oracle:audit ("NOAUDIT" OR "AUDIT_TRAIL" OR "DROP AUDIT POLICY")
| table _time DBUSERNAME OS_USERNAME USERHOST statement
| sort -_time
```

### 8. New Oracle Database Account Created

A CREATE USER on a production database. Routine during an application release, and the second half of a persistence step when it is not: an account nobody recognises, with a known password, that survives the cleanup of whatever got the attacker in. Read it together with the DBA grant rule.

- **Severity:** medium
- **ATT&CK:** T1136
- **Data required:** Oracle unified audit trail with a policy covering CREATE USER; statement, DBUSERNAME, USERHOST, OBJECT_NAME
- **False positives:** Application release that creates its own schema owner (pin to the release account); Developer sandbox refresh (should not be on production at all)
- **Triage:**
  1. Identify the creating account and the new user; check whether the new account was granted DBA or a role with broad reads.
  2. Check for a logon by the new account, especially from an address outside the application's range.
  3. Drop the account if it is not in the release record, and review the creator's session.

```spl
index=oracle sourcetype=oracle:audit "CREATE USER"
| table _time DBUSERNAME OS_USERNAME USERHOST statement
| sort -_time
```
