# Email gateway / SEG logs (Proofpoint, Mimecast, Defender for Office)

Detections for secure email gateway logs: malicious attachments, lookalike and spoofed senders, authentication failures claiming your own domain, click-through on rewritten URLs and campaign bursts. Field names follow generic conventions (from, from_domain, reply_to_domain, subject, recipients, attachment_ext, verdict, spf, dkim, dmarc, url) - every gateway (Proofpoint, Mimecast, Defender for Office, IronPort) names these differently, so map them to your schema. Intended for gateway logs with header and verdict detail, not raw SMTP.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Email With Executable or Script Attachment | medium | T1566.001 | `01_executable_attachment.yml` |
| 2 | Corporate-Looking Sender With Freemail Reply-To | medium | T1566.002 | `02_reply_to_mismatch_freemail.yml` |
| 3 | Inbound Mail Claiming Your Own Domain Failing DMARC | high | T1566.002 | `03_dmarc_fail_own_domain.yml` |
| 4 | User Clicked a URL the Gateway Rewrote and Verdicts Malicious | high | T1204.001 | `04_malicious_url_click.yml` |
| 5 | Same Subject to Many Recipients (Phishing Campaign Burst) | medium | T1566 | `05_same_subject_burst.yml` |
| 6 | Password-Protected Archive Attachment | medium | T1027 | `06_encrypted_archive_attachment.yml` |

## Rule details

### 1. Email With Executable or Script Attachment

An inbound email carrying an executable or active-content attachment (.exe, .scr, .js, .vbs, .ps1, .bat, .com, .pif, .lnk, .iso, .img). The classic malware-delivery shape; most gateways block these outright, so an allowed one matters.

- **Severity:** medium
- **ATT&CK:** T1566.001
- **Data required:** Gateway message logs with attachment file names or extensions
- **False positives:** IT distributing tools internally (route those through a share instead); Signed installers from known vendors (allowlist per sender)
- **Triage:**
  1. Check the verdict: if the gateway quarantined it, confirm no user self-released it.
  2. Look up the attachment hash (if logged) in VirusTotal and your intel watchlists.
  3. Search the same sender and attachment name across all recipients to scope the campaign.

```spl
index=email direction=inbound (attachment_ext="*.exe" OR attachment_ext="*.scr" OR attachment_ext="*.js" OR attachment_ext="*.vbs" OR attachment_ext="*.iso" OR attachment_ext="*.lnk")
| stats count values(recipients) as rcpts by from subject attachment_ext
| sort -count
```

### 2. Corporate-Looking Sender With Freemail Reply-To

The From domain looks corporate but the Reply-To points at a freemail provider (gmail, outlook, yahoo, hotmail, proton). Replies then leave the real organisation's mail system: the standard BEC / CEO-fraud setup.

- **Severity:** medium
- **ATT&CK:** T1566.002
- **Data required:** Gateway logs with both From and Reply-To domains
- **False positives:** Legitimate vendors whose ticketing system sets a freemail reply-to (rare, verify); Newsletters with mismatched headers
- **Triage:**
  1. Read the message: requests for payment changes, gift cards or secrecy are BEC until proven otherwise.
  2. Check whether the From domain is a lookalike of a real partner (one-letter swaps).
  3. Warn the recipient before they reply; search for other mail from the same pair.

```spl
index=email direction=inbound (reply_to_domain="*gmail.com" OR reply_to_domain="*outlook.com" OR reply_to_domain="*proton.me" OR reply_to_domain="*yahoo.com")
| where NOT match(from_domain, "(gmail|outlook|hotmail|yahoo|proton)")
| stats count values(recipients) as rcpts by from_domain reply_to_domain subject
| sort -count
```

### 3. Inbound Mail Claiming Your Own Domain Failing DMARC

An inbound message whose From domain is one of your own domains but which fails DMARC (or both SPF and DKIM). Either your own sending is misconfigured or someone outside is spoofing you to your users.

- **Severity:** high
- **ATT&CK:** T1566.002
- **Data required:** Gateway logs with authentication results (SPF, DKIM, DMARC) per message
- **False positives:** Misconfigured internal application or marketing platform sending as you; Mailing lists that break DKIM and SPF in transit
- **Triage:**
  1. List all sources sending as your domain and fix or block each one; this doubles as DMARC-rollout telemetry.
  2. If the source IP is not a known sender of yours, treat as spoofing and hunt the recipients.
  3. Move the domain to DMARC p=reject once the legitimate sources are mapped.

```spl
index=email direction=inbound from_domain="*example.com" (dmarc=fail OR (spf=fail dkim=fail))
| stats count values(recipients) as rcpts by src_ip from subject
| sort -count
```

### 4. User Clicked a URL the Gateway Rewrote and Verdicts Malicious

A click-time verdict of malicious or phishing on a rewritten URL. The user has already clicked, so the question is what happened on the endpoint next. This is the highest-value event most gateways produce.

- **Severity:** high
- **ATT&CK:** T1204.001
- **Data required:** Gateway URL-rewrite / click-time protection logs with verdicts
- **False positives:** Stale categorisation of a site that has since been cleaned; Security staff detonating links (allowlist the SOC)
- **Triage:**
  1. Call the user: did they enter credentials or open a download? Reset credentials if yes.
  2. Check the endpoint for the downloaded file or child browser processes (EDR).
  3. Block the URL and sender, then search gateway logs for other recipients of the same message.

```spl
index=email event=url_click (verdict=malicious OR verdict=phishing)
| table _time user url from subject
| sort -_time
```

### 5. Same Subject to Many Recipients (Phishing Campaign Burst)

The same subject line delivered to twenty or more recipients within ten minutes. Legitimate bulk mail comes from known platforms; a burst from a fresh external sender is a campaign landing.

- **Severity:** medium
- **ATT&CK:** T1566
- **Data required:** Gateway logs with subject and recipient per message
- **Threshold:** `{"count": 20, "window": "10m", "by": "subject"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Legitimate newsletters and HR announcements (allowlist known bulk senders); Monitoring alerts mailed to a distribution list
- **Triage:**
  1. Read one copy: credential lure, invoice lure or attachment?
  2. Quarantine every copy, not just reported ones.
  3. Check who clicked or opened attachments and start from those users.

```spl
index=email direction=inbound
| bin _time span=10m
| stats dc(recipients) as rcpts values(from) as senders by _time subject
| where rcpts>=20
| sort -rcpts
```

### 6. Password-Protected Archive Attachment

An inbound encrypted ZIP/7z/RAR attachment. Encryption defeats gateway content scanning, which is exactly why attackers use it; the password rides in the message body ('password: invoice123').

- **Severity:** medium
- **ATT&CK:** T1027
- **Data required:** Gateway logs that flag encrypted archives (most SEGs detect this)
- **False positives:** Some legacy business processes still exchange password-protected archives; HR documents sent encrypted (verify the sender)
- **Triage:**
  1. Detonate the attachment in a sandbox with the password from the body.
  2. If undeliverable to a sandbox, treat the sender as hostile until the user confirms the business context.
  3. Search for other mail from the same sender or with the same archive hash.

```spl
index=email direction=inbound encrypted=true (attachment_ext="*.zip" OR attachment_ext="*.7z" OR attachment_ext="*.rar")
| stats count values(recipients) as rcpts by from subject attachment_ext
| sort -count
```
