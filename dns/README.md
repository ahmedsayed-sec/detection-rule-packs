# DNS query logs (resolver, Zeek, Sysmon 22)

Detections for DNS abuse: DGA-style NXDOMAIN bursts, tunneling (long names, many labels, TXT volume), zone transfer attempts and high-risk TLDs. Source-agnostic: works from DNS server query logs, Zeek dns.log, Sysmon event 22 or firewall DNS logs - map the field names to your source.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Burst of NXDOMAIN Responses From One Host (Possible DGA) | medium | T1568.002 | `01_nxdomain_burst.yml` |
| 2 | Unusually Long DNS Query Name (Possible Tunneling) | medium | T1071.004 | `02_long_query_name.yml` |
| 3 | DNS Query With Many Subdomain Labels (Possible Tunneling) | low | T1071.004 | `03_many_labels_query.yml` |
| 4 | High Volume of TXT Queries From One Host (Possible Exfiltration) | medium | T1071.004, T1041 | `04_txt_query_volume.yml` |
| 5 | DNS Zone Transfer (AXFR) Attempt | high | T1590.002 | `05_zone_transfer_attempt.yml` |
| 6 | Query to a High-Abuse Free TLD | low | T1071.004 | `06_high_risk_tld_query.yml` |

## Rule details

### 1. Burst of NXDOMAIN Responses From One Host (Possible DGA)

Twenty or more NXDOMAIN answers to one host within five minutes. Malware with a domain-generation algorithm resolves hundreds of random names, most of which do not exist.

- **Severity:** medium
- **ATT&CK:** T1568.002
- **Data required:** DNS responses with response code (Windows DNS analytical log, BIND querylog with responses, Zeek dns.log rcode_name, Infoblox)
- **Threshold:** `{"count": 20, "window": "5m", "by": "src_ip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Misconfigured application retrying a dead name in a loop; Browser with a broken search-domain suffix list; Ad/tracker blocking at the resolver
- **Triage:**
  1. List the queried names: random-looking strings across one parent (or many parents) is DGA; one repeated name is a misconfiguration.
  2. Check the host for the process issuing the queries (Sysmon 22 gives the process on Windows).
  3. If DGA-like, isolate the host and sinkhole the observed names while scoping.

```spl
index=dns rcode=NXDOMAIN
| bin _time span=5m
| stats count dc(query) as names by _time src
| where count>=20
| sort -count
```

### 2. Unusually Long DNS Query Name (Possible Tunneling)

A query name of 120 characters or more. Legitimate names are rarely that long; encoded payloads in tunneling tools push names to the 253-byte limit.

- **Severity:** medium
- **ATT&CK:** T1071.004
- **Data required:** DNS query logs with the full qname (any source)
- **False positives:** Some CDNs and mail-validation (long DKIM/SPF) names can approach the limit; K8s/service-mesh generated names
- **Triage:**
  1. Decode the leftmost labels: base32/base64-looking payloads confirm tunneling; readable text suggests a legit service.
  2. Count queries per minute from the same source to the same parent domain - tunneling is high-volume.
  3. Check the parent domain's age and reputation; newly registered + long labels is a strong pair.

```spl
index=dns
| eval qlen=len(query)
| where qlen>=120
| stats count values(query) as samples by src query
| sort -count
```

### 3. DNS Query With Many Subdomain Labels (Possible Tunneling)

A query name with five or more labels. Chunked tunneling payloads split data across many subdomain levels.

- **Severity:** low
- **ATT&CK:** T1071.004
- **Data required:** DNS query logs with the full qname
- **False positives:** Deep cloud/CDN naming (e.g. *.blob.core.windows.net style hierarchies); Internal zones with deep delegation
- **Triage:**
  1. Pair with long_query_name and TXT volume: one alone is weak, all three together is a tunnel.
  2. Identify the parent domain and check registration age.
  3. Baseline per-host label depth; alert on outliers, not the raw count.

```spl
index=dns
| eval labels=mvcount(split(query,"."))
| where labels>=5
| stats count by src query
| sort -count
```

### 4. High Volume of TXT Queries From One Host (Possible Exfiltration)

Fifteen or more TXT record queries from one host in five minutes. TXT records carry arbitrary data both ways and are a tunneling staple.

- **Severity:** medium
- **ATT&CK:** T1071.004, T1041
- **Data required:** DNS query logs with record type
- **Threshold:** `{"count": 15, "window": "5m", "by": "src_ip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Email-heavy hosts doing SPF/DKIM/DMARC lookups; ACME/Let's Encrypt dns-01 challenges
- **Triage:**
  1. Look at the queried names: TXT to an unfamiliar parent domain is the signal, TXT to your own mail domains is normal.
  2. Check response sizes if available - tunneling responses are large.
  3. Confirm whether the host runs mail or ACME tooling before treating as malicious.

```spl
index=dns record_type=TXT
| bin _time span=5m
| stats count dc(query) as names by _time src
| where count>=15
| sort -count
```

### 5. DNS Zone Transfer (AXFR) Attempt

An AXFR query asks a server to transfer the whole zone. Almost never legitimate from a non-secondary server; it hands an attacker your full internal naming map.

- **Severity:** high
- **ATT&CK:** T1590.002
- **Data required:** DNS server query logs with record type (Windows DNS, BIND, Infoblox); Zeek logs AXFR as qtype 252
- **False positives:** A newly deployed secondary DNS server syncing (allowlist secondaries); Vulnerability scanners testing DNS config
- **Triage:**
  1. Check the source against the list of authorised secondary servers.
  2. Confirm whether the transfer was refused or answered; an answered AXFR to a stranger is a data exposure.
  3. If refused and external, expect follow-on reconnaissance from the same source.

```spl
index=dns (record_type=AXFR OR qtype=252)
| table _time src query answer
| sort -_time
```

### 6. Query to a High-Abuse Free TLD

A query for a name under a free-registration TLD that is heavily abused for C2 and phishing (.tk, .ml, .ga, .cf, .gq). Weak alone; useful stacked with other signals.

- **Severity:** low
- **ATT&CK:** T1071.004
- **Data required:** DNS query logs with the full qname
- **False positives:** Legitimate small sites hosted on free TLDs; Marketing or short-link services
- **Triage:**
  1. Check how many hosts queried the same name: one host is a click, many hosts is a campaign.
  2. Pivot to the resolving IPs in passive DNS and check them against the intel watchlists.
  3. Look for follow-on connections from the querying host to the resolved IP.

```spl
index=dns (query="*.tk" OR query="*.ml" OR query="*.ga" OR query="*.cf" OR query="*.gq")
| stats count dc(src) as hosts by query
| sort -count
```
