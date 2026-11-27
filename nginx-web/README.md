# nginx and Apache web server access logs

Detections for web attacks seen in nginx or Apache access logs (combined format). Sigma field names follow the webserver category: cs-uri-stem, cs-uri-query, cs-method, sc-status, c-useragent, c-ip.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Path Traversal Attempt in Request | medium | T1190 | `01_path_traversal.yml` |
| 2 | SQL Injection Patterns in Query String | high | T1190 | `02_sqli_patterns.yml` |
| 3 | Log4Shell JNDI Lookup in Request | critical | T1190 | `03_log4shell_jndi.yml` |
| 4 | Suspicious Command Parameter on Script in Upload or Temp Path | high | T1505.003 | `04_webshell_access.yml` |
| 5 | Known Scanner or Attack Tool User Agent | low | T1595.002 | `05_scanner_user_agents.yml` |
| 6 | Probe for Sensitive Files | medium | T1595.003, T1083 | `06_sensitive_file_probe.yml` |
| 7 | Shellshock Pattern in Request | high | T1190 | `07_shellshock.yml` |
| 8 | OS Command Injection Characters in Query | medium | T1059.004, T1190 | `08_command_injection_chars.yml` |
| 9 | Burst of 404 Responses From One Client | low | T1595.003 | `09_error_burst_404.yml` |
| 10 | Login Endpoint Brute Force | medium | T1110.003, T1110.004 | `10_login_bruteforce.yml` |

## Rule details

### 1. Path Traversal Attempt in Request

Request containing directory traversal sequences, plain or URL-encoded.

- **Severity:** medium
- **ATT&CK:** T1190
- **Data required:** nginx/Apache access logs with the full request URI (not truncated)
- **False positives:** Rare legitimate apps that pass relative paths in parameters
- **Triage:**
  1. Check status code: 200 with large size on a sensitive file means likely success.
  2. See whether the same client tried other payloads.
  3. Verify the application normalises paths; patch if not.

```spl
index=web sourcetype=access_combined (uri_query="*../*" OR uri_query="*%2e%2e%2f*" OR uri_path="*../*")
| stats count values(status) as statuses by clientip uri_path
```

### 2. SQL Injection Patterns in Query String

Common SQL injection strings in the request query.

- **Severity:** high
- **ATT&CK:** T1190
- **Data required:** nginx/Apache access logs. POST bodies are not logged by default, so POST injection is not covered.
- **False positives:** Security scanners; Search pages where users legitimately type SQL words
- **Triage:**
  1. Review status and response size for the request and the ones around it.
  2. Check the database or application error logs for SQL errors at the same time.
  3. Block the source and review the parameter for parameterised queries.

```spl
index=web sourcetype=access_combined
| eval q=lower(urldecode(uri_query))
| where like(q,"%union select%") OR like(q,"%information_schema%") OR like(q,"%sleep(%") OR like(q,"%' or 1=1%")
| stats count values(status) by clientip uri_path
```

### 3. Log4Shell JNDI Lookup in Request

${jndi: strings in the URI or user agent, the exploitation pattern for CVE-2021-44228. Still scanned for in 2026.

- **Severity:** critical
- **ATT&CK:** T1190
- **Data required:** nginx/Apache access logs including user agent. Headers other than User-Agent and Referer are not logged by default.
- **False positives:** Scanner traffic from your own security team
- **Triage:**
  1. If the backend runs Java, check the Log4j version and outbound connections to the callback host.
  2. Look for DNS queries to the callback domain.
  3. Hunt other logged headers if you log them.

```spl
index=web sourcetype=access_combined ("${jndi:" OR "%24%7bjndi")
| stats count by clientip useragent uri
```

### 4. Suspicious Command Parameter on Script in Upload or Temp Path

Requests to a script under an upload, image or temp directory with command-like parameters, typical of web shell use.

- **Severity:** high
- **ATT&CK:** T1505.003
- **Data required:** nginx/Apache access logs
- **False positives:** Rare upload handlers that legitimately take a 'command' parameter
- **Triage:**
  1. Fetch the file from disk (not via HTTP) and check content and creation time.
  2. Find the upload request that created it.
  3. Look for child processes of the web server user (see soc-incident-playbooks web shell playbook).

```spl
index=web sourcetype=access_combined (uri_path="*/uploads/*" OR uri_path="*/upload/*" OR uri_path="*/tmp/*") (uri_path="*.php" OR uri_path="*.jsp" OR uri_path="*.aspx") (uri_query="*cmd=*" OR uri_query="*whoami*")
| stats count values(status) by clientip uri_path
```

### 5. Known Scanner or Attack Tool User Agent

User agents of common scanning and exploitation tools.

- **Severity:** low
- **ATT&CK:** T1595.002
- **Data required:** nginx/Apache access logs with user agent
- **False positives:** Your own approved scanning
- **Triage:**
  1. Low severity alone. Correlate with 4xx counts and payload rules from the same IP.
  2. Add repeat offenders to a blocklist.
  3. Ignore known internal scanner IPs via an allowlist.

```spl
index=web sourcetype=access_combined useragent IN ("*sqlmap*","*nikto*","*gobuster*","*wfuzz*","*nuclei*","*masscan*")
| stats count by clientip useragent
```

### 6. Probe for Sensitive Files

Requests for dotfiles, config backups and credentials files that should never be served.

- **Severity:** medium
- **ATT&CK:** T1595.003, T1083
- **Data required:** nginx/Apache access logs
- **False positives:** Rare: legitimate apps do not expose these paths
- **Triage:**
  1. A 200 response means the file is exposed: remove it, rotate every secret in it, and treat the secrets as leaked.
  2. Check the same client for other probes.
  3. Add deny rules for dotfiles at the web server.

```spl
index=web sourcetype=access_combined (uri_path="*/.env" OR uri_path="*/.git/config" OR uri_path="*/wp-config.php" OR uri_path="*/.aws/credentials")
| stats count values(status) as statuses by clientip uri_path
```

### 7. Shellshock Pattern in Request

Bash function definition in headers or query ('() { :;};'), the CVE-2014-6271 exploit string.

- **Severity:** high
- **ATT&CK:** T1190
- **Data required:** nginx/Apache access logs with user agent
- **False positives:** None expected
- **Triage:**
  1. Check whether CGI/bash handlers are in use on the target.
  2. Check outbound connections from the web server.
  3. Block source.

```spl
index=web sourcetype=access_combined ("() {")
| stats count by clientip uri useragent
```

### 8. OS Command Injection Characters in Query

Shell metacharacters followed by common recon commands in query parameters.

- **Severity:** medium
- **ATT&CK:** T1059.004, T1190
- **Data required:** nginx/Apache access logs
- **False positives:** Search terms that include these characters
- **Triage:**
  1. Check the app code path that takes this parameter.
  2. Look for outbound connections from the web server shortly after.
  3. Review for dropped files in web root or /tmp.

```spl
index=web sourcetype=access_combined
| eval q=lower(urldecode(uri_query))
| where match(q,"(;|\\|)\\s*(cat|id|wget|curl|whoami)\\b")
| stats count by clientip uri_path
```

### 9. Burst of 404 Responses From One Client

50 or more 404 responses from one IP within five minutes, typical of content discovery.

- **Severity:** low
- **ATT&CK:** T1595.003
- **Data required:** nginx/Apache access logs
- **Threshold:** `{"count": 50, "window": "5m", "by": "c-ip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Broken links after a deploy; Crawlers
- **Triage:**
  1. Check the user agent and whether the IP belongs to a search engine.
  2. Look for 200 responses to the same client on interesting paths.
  3. Rate limit or block.

```spl
index=web sourcetype=access_combined status=404
| bin _time span=5m
| stats count dc(uri_path) as paths by _time clientip
| where count>=50
```

### 10. Login Endpoint Brute Force

20 or more POST requests to a login path with 401 or 403 responses from one IP in five minutes.

- **Severity:** medium
- **ATT&CK:** T1110.003, T1110.004
- **Data required:** nginx/Apache access logs. Only works if the app returns 401/403 on failure; many apps return 200, so check yours.
- **Threshold:** `{"count": 20, "window": "5m", "by": "c-ip"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Users behind a shared NAT with a broken saved password
- **Triage:**
  1. Check if any attempt from the IP returned a success (302 or 200 with a different size).
  2. Look at the usernames targeted (application logs).
  3. Enable rate limiting (limit_req) and lockout or MFA.

```spl
index=web sourcetype=access_combined method=POST (uri_path="*/login*" OR uri_path="*/wp-login.php") (status=401 OR status=403)
| bin _time span=5m
| stats count by _time clientip uri_path
| where count>=20
```
