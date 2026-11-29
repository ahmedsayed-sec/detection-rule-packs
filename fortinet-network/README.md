# Fortinet FortiGate firewall and network

Detections for FortiGate key=value syslog (traffic, UTM and event logs). Field names follow the raw FortiOS log format (srcip, dstip, dstport, action, logdesc). If you use the Splunk CIM, map them to src, dest and dest_port.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | FortiGate Admin Login Failed | medium | T1110 | `01_admin_login_failed.yml` |
| 2 | FortiGate Administrator Account Added or Changed | high | T1136, T1098 | `02_admin_account_changed.yml` |
| 3 | IPS High or Critical Severity Signature Triggered | high | T1190 | `03_ips_high_severity.yml` |
| 4 | Internal Host Connecting Out to the Internet on RDP, SMB, Telnet or WinRM | medium | T1021, T1048 | `04_outbound_admin_protocols.yml` |
| 5 | Port Scan: One Source Hitting Many Destination Ports | medium | T1046 | `05_port_scan.yml` |
| 6 | Allowed Traffic to IP on Threat Intel Blocklist | high | T1071 | `06_traffic_to_ioc_list.yml` |
| 7 | Unusually Large Outbound Transfer | medium | T1041 | `07_large_outbound_transfer.yml` |
| 8 | Web Filter Blocked Malicious or Phishing Category | medium | T1566.002 | `08_webfilter_malicious_category.yml` |

## Index, sourcetype and field names

Field names and sourcetypes were checked against a real FortiGate traffic log forwarded by syslog into Splunk (sourcetype `fortigate_traffic`, key=value format). Confirmed in that log: type, subtype, level, logid, srcip, srcport, srcintf, dstip, dstport, dstintf, srccountry, dstcountry ("Reserved" for private addresses), action, policyid, policyname, service, proto, sentbyte, rcvdbyte, devname. The queries use `index=network` as a placeholder. Replace it with your own index name.

Traffic `action` values include accept, close, deny, client-rst, server-rst, timeout and ip-conn. A session that was allowed by policy but ended by a TCP reset (client-rst, server-rst) or a timeout is still allowed traffic, so rules 4, 6 and 7 include those values. `sourcetype=fortigate_event` and `fortigate_utm` (rules 1 to 3 and 8), and the `user` field on traffic logs, are not verified against real logs. Some FortiOS versions use srcuser instead of user.

## Rule details

### 1. FortiGate Admin Login Failed

Failed administrative login to the FortiGate. Repeated failures suggest password guessing against the management interface.

- **Severity:** medium
- **ATT&CK:** T1110
- **Data required:** FortiGate event logs (system) forwarded by syslog
- **Threshold:** `{"count": 3, "window": "10m", "by": "srcip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Admin typo; Monitoring system with an expired API or SSH credential
- **Triage:**
  1. Check srcip: management network, VPN pool or the internet.
  2. If the management interface is reachable from WAN, restrict it with trusted hosts immediately.
  3. Check for a later successful admin login from the same source.

```spl
index=network sourcetype=fortigate_event logdesc="Admin login failed"
| bin _time span=10m
| stats count values(user) as users by _time srcip devname
| where count>=3
```

### 2. FortiGate Administrator Account Added or Changed

Configuration change under system.admin, which holds administrator accounts.

- **Severity:** high
- **ATT&CK:** T1136, T1098
- **Data required:** FortiGate event logs with configuration change auditing (cfgpath, cfgattr, user)
- **False positives:** Planned admin onboarding or offboarding
- **Triage:**
  1. Match to a change ticket.
  2. Review who made the change (user, ui, srcip).
  3. Diff the admin list and profile permissions against the last backup.

```spl
index=network sourcetype=fortigate_event cfgpath="system.admin*"
| table _time devname user ui action cfgpath cfgattr
```

### 3. IPS High or Critical Severity Signature Triggered

IPS signature with severity high or critical, raised against traffic that was allowed or only monitored.

- **Severity:** high
- **ATT&CK:** T1190
- **Data required:** FortiGate UTM IPS logs
- **False positives:** Authorised vulnerability scans; Noisy signatures on legacy applications
- **Triage:**
  1. Identify attack name and CVE; check the destination is actually vulnerable.
  2. If action was not 'dropped' or 'blocked', treat the attempt as reaching the target and check the destination host logs.
  3. Block the source if external and repeated.

```spl
index=network sourcetype=fortigate_utm subtype=ips (severity=critical OR severity=high)
| stats count values(attack) as attacks values(action) as actions by srcip dstip
```

### 4. Internal Host Connecting Out to the Internet on RDP, SMB, Telnet or WinRM

Allowed outbound sessions on protocols that normally stay internal. Can show lateral tooling, exposure or data movement.

- **Severity:** medium
- **ATT&CK:** T1021, T1048
- **Data required:** FortiGate traffic logs with dstcountry populated (geography database enabled)
- **False positives:** Approved remote support or cloud file shares over SMB (rare)
- **Triage:**
  1. Find the internal host and its owner and what process opened the connection (EDR).
  2. Check destination reputation and whether it appears in the IOC feed.
  3. Block the port outbound if no business need.

```spl
index=network sourcetype=fortigate_traffic (action=accept OR action=close) dstport IN (445,3389,23,5985,5986) dstcountry!="Reserved"
| stats sum(sentbyte) as bytes_out values(dstport) as ports by srcip dstip dstcountry
```

### 5. Port Scan: One Source Hitting Many Destination Ports

One source IP reaching 50 or more distinct destination ports on a destination within five minutes (denied or allowed).

- **Severity:** medium
- **ATT&CK:** T1046
- **Data required:** FortiGate traffic logs, including denied sessions (log violation traffic enabled)
- **Threshold:** `{"count": 50, "window": "5m", "by": "srcip", "distinct": "dstport"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Approved vulnerability scanners; Backup or monitoring tools polling many ports
- **Triage:**
  1. Check scanner allowlist.
  2. If internal and unexpected, isolate the source and ask EDR what process is running.
  3. If external, confirm exposure of the scanned services.

```spl
index=network sourcetype=fortigate_traffic
| bin _time span=5m
| stats dc(dstport) as ports count by _time srcip dstip
| where ports>=50
```

### 6. Allowed Traffic to IP on Threat Intel Blocklist

Firewall allowed a session to an IP present in an indicator list (for example the CSV produced by threat-intel-aggregator).

- **Severity:** high
- **ATT&CK:** T1071
- **Data required:** FortiGate traffic logs plus a Splunk lookup, ioc_ips.csv, with an 'ip' column
- **Threshold:** `{"count": 1, "window": "1d", "by": "dstip", "note": "match requires the IOC lookup; see SPL"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Stale or over-broad indicators (shared hosting, CDN IPs); Researcher or sandbox traffic
- **Triage:**
  1. Check the indicator source, age and confidence.
  2. Identify the internal host and review its process and DNS activity.
  3. If confirmed, isolate and add an enforced block.

```spl
index=network sourcetype=fortigate_traffic (action=accept OR action=close)
| lookup ioc_ips.csv ip as dstip OUTPUT source as ioc_source
| where isnotnull(ioc_source)
| stats count values(ioc_source) by srcip dstip
```

### 7. Unusually Large Outbound Transfer

Single session sending more than 500 MB to an external address.

- **Severity:** medium
- **ATT&CK:** T1041
- **Data required:** FortiGate traffic logs with sentbyte and dstcountry
- **Threshold:** `{"count": 1, "window": "session", "by": "sentbyte", "note": "sentbyte > 500000000; see SPL"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Cloud backups, software updates uploaded to vendors, video calls
- **Triage:**
  1. Resolve the destination and see if it is a known backup or SaaS endpoint.
  2. Check what the host and user normally send.
  3. If unknown, capture session details and escalate as possible exfiltration.

```spl
index=network sourcetype=fortigate_traffic dstcountry!="Reserved" sentbyte>500000000
| stats sum(sentbyte) as bytes by srcip dstip dstcountry user
```

### 8. Web Filter Blocked Malicious or Phishing Category

A user tried to reach a site categorised as malicious or phishing. Block events show an attempt, which can point to a phishing click.

- **Severity:** medium
- **ATT&CK:** T1566.002
- **Data required:** FortiGate UTM web filter logs with catdesc, hostname, url, user
- **False positives:** Security staff testing links; Miscategorised sites
- **Triage:**
  1. Find who clicked and from which email (check mail logs for the URL).
  2. See whether other users hit the same host.
  3. Reset credentials if the user submitted anything.

```spl
index=network sourcetype=fortigate_utm subtype=webfilter action=blocked (catdesc="*Malicious*" OR catdesc="*Phishing*")
| stats count values(hostname) as hosts by srcip user catdesc
```
