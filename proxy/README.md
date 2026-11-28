# Web proxy logs (Squid, Blue Coat, Zscaler, SWG)

Detections for web proxy / secure web gateway logs: tool downloads, direct-to-IP requests, tunneling over CONNECT, POST-based exfiltration, uncategorised domains and scripting-tool user agents. Source-agnostic: field names follow common conventions (src_ip, url, dest, method, action, user_agent, bytes_out, category) - map them to your proxy's schema (Squid access.log, Blue Coat main, Zscaler, FortiGate webfilter all differ).

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Executable or Script Downloaded From the Web | medium | T1105 | `01_suspicious_filetype_download.yml` |
| 2 | HTTP Request to a Bare IP Address Instead of a Hostname | low | T1071.001 | `02_direct_to_ip_request.yml` |
| 3 | CONNECT Tunnel to a Non-Standard Port | medium | T1572 | `03_connect_unusual_port.yml` |
| 4 | Large Outbound POST Volume to One Domain (Possible Exfiltration) | medium | T1567.002 | `04_post_volume_exfil.yml` |
| 5 | Request to an Uncategorised or Parked Domain | low | T1071.001 | `05_uncategorised_domain.yml` |
| 6 | Scripting-Tool User Agent (curl, wget, PowerShell, python-requests) | low | T1105 | `06_scripting_user_agent.yml` |

## Rule details

### 1. Executable or Script Downloaded From the Web

An allowed request for an executable or script file type (.exe, .msi, .dll, .scr, .ps1, .vbs, .js, .jar). Most users never download these directly; malware staging does.

- **Severity:** medium
- **ATT&CK:** T1105
- **Data required:** Proxy logs with full URL and action (Squid, Blue Coat, Zscaler, SWG)
- **False positives:** IT staff pulling installers or admin tools; Software-update systems fetching signed binaries
- **Triage:**
  1. Check the domain's reputation and registration age; a download from a newly registered or uncategorised domain is the priority case.
  2. Identify the requesting user and process; confirm whether the file reached the endpoint (EDR file-create).
  3. Hash the downloaded file and look it up in VirusTotal or your intel watchlists.

```spl
index=proxy action=allowed (url="*.exe" OR url="*.msi" OR url="*.dll" OR url="*.scr" OR url="*.ps1" OR url="*.vbs" OR url="*.js" OR url="*.jar")
| stats count values(url) as urls by src_ip user
| sort -count
```

### 2. HTTP Request to a Bare IP Address Instead of a Hostname

A request whose authority is a bare IP rather than a hostname. Browsers almost never do this on their own; hardcoded C2 and staging URLs often skip DNS entirely.

- **Severity:** low
- **ATT&CK:** T1071.001
- **Data required:** Proxy logs with the destination host field separate from the URL path
- **False positives:** Appliance and printer management pages bookmarked by IP; Legacy internal apps addressed by IP (allowlist them)
- **Triage:**
  1. Look up the IP in passive DNS and your intel watchlists; no reverse DNS and no owner is a bad sign.
  2. Check what process on the host made the request (Sysmon 3 or EDR network connect).
  3. Repeated requests on a timer from one host is stronger than a single hit.

```spl
index=proxy
| regex dest="^\d{1,3}(\.\d{1,3}){3}$"
| where NOT cidrmatch("10.0.0.0/8", dest) AND NOT cidrmatch("192.168.0.0/16", dest)
| stats count values(url) as urls by src_ip dest
| sort -count
```

### 3. CONNECT Tunnel to a Non-Standard Port

An HTTP CONNECT to a destination port other than 443. CONNECT is meant for TLS tunneling to 443; other ports are common for hiding SSH, RDP or custom C2 inside the proxy.

- **Severity:** medium
- **ATT&CK:** T1572
- **Data required:** Proxy logs with method and destination port
- **False positives:** Developers tunneling to staging services on odd ports; Some VPN clients tunnel over CONNECT to 8443 or similar
- **Triage:**
  1. Identify the destination and port: 22, 3389 or 1080 are the interesting ones.
  2. Check duration and bytes; a long-lived high-volume CONNECT is a tunnel, a short failed one is a probe.
  3. Confirm with the user whether an approved tool (VPN client, dev tooling) explains it.

```spl
index=proxy method=CONNECT NOT dest_port=443
| stats count sum(bytes_out) as out by src_ip dest dest_port
| sort -out
```

### 4. Large Outbound POST Volume to One Domain (Possible Exfiltration)

More than 50 MB uploaded to a single external domain by one host in one hour. Browsers upload rarely and in small amounts; staged exfil over HTTPS POST is steady and large.

- **Severity:** medium
- **ATT&CK:** T1567.002
- **Data required:** Proxy logs with method, bytes_out and per-domain aggregation
- **Threshold:** `{"count": 50, "window": "1h", "by": "src_ip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Cloud backup or sync clients (OneDrive, Google Drive, Dropbox); Video uploads, large form submissions, CI artifact pushes
- **Triage:**
  1. Compare the destination against your approved sync/backup services first.
  2. Look at the timing pattern: uniform intervals and uniform sizes suggest tooling, not a person.
  3. Check the destination domain's age and category; exfil to a newly registered domain is the priority case.

```spl
index=proxy method=POST action=allowed
| bin _time span=1h
| stats sum(bytes_out) as out count by _time src_ip dest
| where out>52428800
| sort -out
```

### 5. Request to an Uncategorised or Parked Domain

A request the proxy could not categorise, or categorised as parked/newly-registered. Attackers use fresh domains precisely because they have no category or reputation yet. Weak alone; stack with other signals.

- **Severity:** low
- **ATT&CK:** T1071.001
- **Data required:** Proxy/SWG logs with URL category (Blue Coat, Zscaler, FortiGate webfilter)
- **False positives:** Small legitimate business sites not yet categorised; Brand-new SaaS tools before categorisation catches up
- **Triage:**
  1. Check how many hosts visited the domain: one host is a click, many hosts is a campaign.
  2. Pivot to the domain in passive DNS; check registration age and name servers.
  3. If the visit follows an inbound email link (check gateway logs), treat as phishing follow-through.

```spl
index=proxy (category=uncategorized OR category="Newly Registered" OR category=parked)
| stats count dc(src_ip) as hosts by dest category
| sort -count
```

### 6. Scripting-Tool User Agent (curl, wget, PowerShell, python-requests)

A request whose user agent is a command-line or scripting HTTP client. People browse with browsers; curl, wget, PowerShell and python-requests in proxy logs usually mean a script, and in an incident they often mean the attacker's script.

- **Severity:** low
- **ATT&CK:** T1105
- **Data required:** Proxy logs with user agent string
- **False positives:** Monitoring and health-check scripts; Package managers and update services (allowlist known servers)
- **Triage:**
  1. Identify the source host and what process ran (Sysmon 3 links the connection to the process).
  2. Check what was downloaded and where it was written on disk.
  3. A scripting UA from a user workstation is more suspicious than from a server.

```spl
index=proxy (user_agent="*curl*" OR user_agent="*wget*" OR user_agent="*PowerShell*" OR user_agent="*python-requests*")
| stats count values(url) as urls by src_ip user_agent
| sort -count
```
