# VPN and remote access logs (SSL VPN, IPsec, any remote-access gateway)

Detections for VPN and remote-access gateways: credential attacks against the VPN, unusual logins, concurrent sessions, exposed admin interfaces, MFA push fatigue and large downloads over the tunnel. Source-agnostic: field names follow generic conventions (user, src_ip, result, event, geo_country, bytes_in) - every gateway (FortiGate SSL VPN, Palo Alto GlobalProtect, Cisco AnyConnect, OpenVPN, WireGuard) names these differently, so map them to your schema.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Burst of VPN Authentication Failures From One Source | medium | T1110.001 | `01_auth_failure_burst.yml` |
| 2 | VPN Login From a Country Outside the Expected Set | medium | T1078 | `02_login_unexpected_country.yml` |
| 3 | Same VPN User Connected From Two IPs at Once | medium | T1078 | `03_concurrent_sessions_distinct_ip.yml` |
| 4 | VPN Appliance Admin Login From an External IP | high | T1078 | `04_admin_console_external.yml` |
| 5 | Unusually Large Download Over a VPN Session | low | T1048 | `05_session_download_volume.yml` |
| 6 | Burst of MFA Push Challenges to One User (MFA Fatigue) | high | T1621 | `06_mfa_push_burst.yml` |

## Rule details

### 1. Burst of VPN Authentication Failures From One Source

Ten or more failed VPN logins from one source IP within five minutes. Password spraying and brute force against VPN gateways is one of the most common initial-access patterns.

- **Severity:** medium
- **ATT&CK:** T1110.001
- **Data required:** VPN gateway authentication logs with source IP and result
- **Threshold:** `{"count": 10, "window": "5m", "by": "src_ip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** User with an expired password saved in a client that keeps retrying; Scheduled script with a stale service credential
- **Triage:**
  1. Check whether the failures use one username (brute force) or many (spraying); spraying is worse.
  2. Look for a success from the same source right after the failures; if found, treat as compromised.
  3. Block the source at the edge and check whether it is a known VPN/Tor exit.

```spl
index=vpn event=auth result=failure
| bin _time span=5m
| stats count dc(user) as users by _time src_ip
| where count>=10
| sort -count
```

### 2. VPN Login From a Country Outside the Expected Set

A successful VPN login from a country your users do not normally work from. One of the strongest cheap signals for stolen VPN credentials, especially outside travel periods.

- **Severity:** medium
- **ATT&CK:** T1078
- **Data required:** VPN logs with GeoIP enrichment on the source IP
- **False positives:** Legitimate travel (confirm with the user or their manager before escalating); Consumer ISP exit nodes geolocated to the wrong country
- **Triage:**
  1. Check the user: are they travelling? A two-minute call settles most of these.
  2. Compare with previous logins: a first-ever country for this user is more suspicious.
  3. Look for impossible travel: a login from Cairo and one from abroad within an hour cannot both be the user.

```spl
index=vpn event=auth result=success NOT geo_country="Egypt*"
| stats count values(geo_country) as countries by user src_ip
| sort -count
```

### 3. Same VPN User Connected From Two IPs at Once

Successful logins for one user from two or more distinct source IPs inside ten minutes. Credentials in use from two places at once means one of them is not the user (or both sessions are tunneled).

- **Severity:** medium
- **ATT&CK:** T1078
- **Data required:** VPN authentication and session logs with user and source IP
- **Threshold:** `{"count": 2, "window": "10m", "by": "user"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** User switching between office network and mobile data; VPN client reconnecting and keeping the old session briefly
- **Triage:**
  1. Compare the two sources: one familiar and one brand new points at the new one.
  2. Check session overlap, not just login order; sequential logins can be roaming, overlapping ones cannot.
  3. If one source is a datacenter or hosting range, treat as compromised and force re-auth.

```spl
index=vpn event=auth result=success
| bin _time span=10m
| stats dc(src_ip) as ips values(src_ip) as sources values(geo_country) as countries by _time user
| where ips>=2
| sort -ips
```

### 4. VPN Appliance Admin Login From an External IP

A login to the VPN gateway's own management interface from a non-internal IP. Admin interfaces should never face the internet; a successful external admin login is close to game over for the perimeter.

- **Severity:** high
- **ATT&CK:** T1078
- **Data required:** VPN appliance management-plane logs (admin UI / SSH to the appliance itself)
- **False positives:** Jump-host or bastion access that egresses via a public IP (allowlist the egress IP); Vendor support access that should be going through the jump host
- **Triage:**
  1. Verify the source IP against approved admin egress addresses; anything else is an incident.
  2. Reset the admin credentials and review the appliance's config changes and created accounts.
  3. Check for known vulnerabilities on the appliance version; external admin logins often follow exploit scanning.

```spl
index=vpn event=admin_login result=success
| where NOT cidrmatch("10.0.0.0/8", src_ip) AND NOT cidrmatch("192.168.0.0/16", src_ip)
| table _time user src_ip
| sort -_time
```

### 5. Unusually Large Download Over a VPN Session

More than 500 MB downloaded by one VPN user within an hour (measured at session end). Remote work rarely moves that much data through the tunnel; large pulls can be staging for theft.

- **Severity:** low
- **ATT&CK:** T1048
- **Data required:** VPN session logs with byte counters (bytes_in / bytes_out)
- **Threshold:** `{"count": 1, "window": "1h", "by": "user"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Engineers pulling VM images, backups or large repos (baseline these); Video-heavy work over full-tunnel VPN
- **Triage:**
  1. Look at what internal resources the session touched in the same window (DNS, internal proxy, file servers).
  2. Compare against the user's normal daily volume; an outlier matters more than the absolute number.
  3. Check whether the session came from an unexpected country at the same time (stacks with login_unexpected_country).

```spl
index=vpn event=session_end
| bin _time span=1h
| stats sum(bytes_in) as downloaded by _time user
| where downloaded>524288000
| sort -downloaded
```

### 6. Burst of MFA Push Challenges to One User (MFA Fatigue)

Five or more MFA push challenges for one user within ten minutes. Attackers with a stolen password hammer the push notification until the user taps approve just to make it stop.

- **Severity:** high
- **ATT&CK:** T1621
- **Data required:** VPN or identity-provider logs with MFA challenge events
- **Threshold:** `{"count": 5, "window": "10m", "by": "user"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Broken VPN client retrying the connection in a loop; User repeatedly mistyping their password
- **Triage:**
  1. Call the user: did they just approve a prompt they did not expect? If yes, reset credentials now.
  2. Check whether any challenge was approved and a session established.
  3. Move the user to number-matching MFA if your IdP supports it; push fatigue disappears with it.

```spl
index=vpn event=mfa_challenge
| bin _time span=10m
| stats count values(result) as results by _time user
| where count>=5
| sort -count
```
