# Linux authentication, sudo and auditd

Detections for SSH, sudo, account changes, persistence and log tampering on Linux hosts (RHEL, SLES, Ubuntu). Written against /var/log/secure or auth.log, plus auditd execve and file-watch events.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | SSH Brute Force: Many Failed Logins From One Source | medium | T1110.001 | `01_ssh_bruteforce_threshold.yml` |
| 2 | SSH Login Succeeded Shortly After Repeated Failures | high | T1110, T1078 | `02_ssh_success_after_failures.yml` |
| 3 | Direct Root Login Over SSH | high | T1078.003 | `03_ssh_root_login.yml` |
| 4 | New Local User Account Created | medium | T1136.001 | `04_new_user_created.yml` |
| 5 | SSH authorized_keys File Modified | high | T1098.004 | `05_authorized_keys_modified.yml` |
| 6 | Cron Job Created or Modified | medium | T1053.003 | `06_cron_persistence.yml` |
| 7 | Log Clearing or History Tampering Commands | high | T1070.002, T1070.003 | `07_log_tampering.yml` |
| 8 | Sudo Used to Spawn a Root Shell | medium | T1548.003 | `08_sudo_shell_escalation.yml` |

## Rule details

### 1. SSH Brute Force: Many Failed Logins From One Source

Ten or more failed SSH password or invalid-user attempts from one source IP within five minutes.

- **Severity:** medium
- **ATT&CK:** T1110.001
- **Data required:** sshd messages from /var/log/secure (RHEL, SLES) or /var/log/auth.log (Debian, Ubuntu)
- **Threshold:** `{"count": 10, "window": "5m", "by": "src_ip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Vulnerability scanner or monitoring probe with a wrong credential; Misconfigured automation retrying with a stale password
- **Triage:**
  1. Check whether the source IP is internal, a known scanner or on the threat-intel blocklist.
  2. Look for an 'Accepted' line from the same source after the failures (see ssh_success_after_failures).
  3. If external and persistent, block at the firewall and confirm password auth is disabled for exposed hosts.

```spl
index=linux sourcetype=linux_secure ("Failed password" OR "Invalid user")
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| bin _time span=5m
| stats count dc(user) as users by _time src_ip host
| where count>=10
```

### 2. SSH Login Succeeded Shortly After Repeated Failures

A successful SSH login from a source that produced several failures in the preceding 10 minutes. Possible successful brute force.

- **Severity:** high
- **ATT&CK:** T1110, T1078
- **Data required:** sshd messages from the auth log
- **Threshold:** `{"count": 1, "window": "10m", "by": "src_ip", "note": "needs a join with prior failures; see SPL"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** User who mistyped their password a few times then logged in
- **Triage:**
  1. Confirm with the account owner whether they just logged in.
  2. List commands run in the session (auditd or shell history) and any new keys or cron entries.
  3. If not the owner, lock the account, kill the session and rotate credentials.

```spl
index=linux sourcetype=linux_secure ("Failed password" OR "Accepted password")
| rex "(?<outcome>Failed|Accepted) password for (invalid user )?(?<user>\S+) from (?<src_ip>\S+)"
| sort 0 src_ip _time
| streamstats time_window=10m count(eval(outcome="Failed")) as prior_fail by src_ip
| where outcome="Accepted" AND prior_fail>=5
```

### 3. Direct Root Login Over SSH

Successful SSH login as root. Root login should normally be disabled (PermitRootLogin no).

- **Severity:** high
- **ATT&CK:** T1078.003
- **Data required:** sshd messages from the auth log
- **False positives:** Break-glass access or legacy backup jobs that still use root
- **Triage:**
  1. Check if a change ticket or break-glass approval exists.
  2. Review source IP and authentication method (key or password).
  3. Disable PermitRootLogin if no business need.

```spl
index=linux sourcetype=linux_secure "Accepted" "for root from"
| rex "Accepted (?<method>\S+) for root from (?<src_ip>\S+)"
| table _time host src_ip method
```

### 4. New Local User Account Created

useradd or adduser executed. Attackers create local accounts for persistence.

- **Severity:** medium
- **ATT&CK:** T1136.001
- **Data required:** auditd EXECVE/SYSCALL records (execve watch) or Sysmon for Linux event 1
- **False positives:** Provisioning scripts and configuration management (Ansible, SUSE Manager)
- **Triage:**
  1. Find who ran it (auid) and from which session.
  2. Check the new account's UID, shell and group membership, especially UID 0 or sudo groups.
  3. Match against an approved provisioning request.

```spl
index=linux sourcetype=linux_audit type=EXECVE (a0="useradd" OR a0="adduser")
| table _time host auid a0 a1 a2 a3
```

### 5. SSH authorized_keys File Modified

Write or attribute change to an authorized_keys file, a common persistence method.

- **Severity:** high
- **ATT&CK:** T1098.004
- **Data required:** auditd file watch: auditctl -w /root/.ssh/ -p wa -k ssh_keys (repeat for home directories)
- **False positives:** Admin adding a key through an approved process; Key rotation tooling
- **Triage:**
  1. Identify the writing process and user from the matching SYSCALL record.
  2. Diff the file against the last known good copy.
  3. Remove unknown keys and look for the same key on other hosts.

```spl
index=linux sourcetype=linux_audit key=ssh_keys
| stats values(name) as files values(exe) as process by host auid _time
```

### 6. Cron Job Created or Modified

File changes under cron directories or crontab edits by a non-standard process.

- **Severity:** medium
- **ATT&CK:** T1053.003
- **Data required:** auditd watches: -w /etc/cron.d -p wa, -w /var/spool/cron -p wa
- **False positives:** Package installs that drop cron files; Admin maintenance
- **Triage:**
  1. Read the new cron entry and the script it runs.
  2. Check file owner and mtime and the process that wrote it.
  3. Search other hosts for the same script path or hash.

```spl
index=linux sourcetype=linux_audit type=PATH (name="/etc/cron*" OR name="/var/spool/cron*")
| stats values(name) by host auid _time
```

### 7. Log Clearing or History Tampering Commands

Commands that truncate or delete logs or wipe shell history.

- **Severity:** high
- **ATT&CK:** T1070.002, T1070.003
- **Data required:** auditd EXECVE with full command line, or Sysmon for Linux event 1
- **False positives:** Logrotate-style cleanup scripts run by admins
- **Triage:**
  1. Determine the user and session; check whether remote logging still has the original data.
  2. Review commands run just before the wipe.
  3. Treat as likely compromise if done by an unexpected user.

```spl
index=linux sourcetype=linux_audit type=EXECVE
| search a0=* ("history -c" OR "unset HISTFILE" OR "truncate -s 0 /var/log" OR "rm /var/log*")
| table _time host auid a0 a1 a2
```

### 8. Sudo Used to Spawn a Root Shell

sudo log lines showing an interactive shell as root, which bypasses command-level auditing.

- **Severity:** medium
- **ATT&CK:** T1548.003
- **Data required:** sudo entries in the auth log
- **False positives:** Admins who habitually use sudo -i or sudo bash
- **Triage:**
  1. Check the user is in an approved admin group.
  2. Use auditd tty/execve records to reconstruct what ran in the shell.
  3. Recommend sudo with specific commands or session logging.

```spl
index=linux sourcetype=linux_secure sudo COMMAND=*
| regex COMMAND="/(bash|sh|su)$"
| table _time host user COMMAND
```
