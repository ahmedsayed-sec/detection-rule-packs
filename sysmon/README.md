# Sysmon (Windows endpoint telemetry)

Deep Sysmon detections: LSASS access, Office applications spawning a shell, service ImagePath changes, WMI event subscription persistence, long DNS queries, remote threads into LSASS, executables written to temp paths and process tampering.

Field names are Sysmon's own (`Image`, `ParentImage`, `CommandLine`, `TargetImage`, `GrantedAccess`, `TargetObject`, `Details`, `QueryName`, `TargetFilename`, `EventType`), which is what Sysmon writes and what most shipping pipelines preserve. In Splunk with the Sysmon add-on the same values usually arrive as `Image`, `ParentImage` and so on, with `EventID` as a string; the SPL below assumes that mapping. Sysmon needs a configuration that actually collects these event types: EID 10 (ProcessAccess) and EID 8 (CreateRemoteThread) are excluded by default in many deployments because of volume, and EID 22 (DnsQuery) needs the DNS client events option. Without them the corresponding rules have nothing to read. Treat EID 10 filtering as a tuning exercise: the LSASS rule as written is the version to start from, not the version to leave alone.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | LSASS Process Access with Credential-Dump Rights | critical | T1003.001 | `01_lsass_access.yml` |
| 2 | Office Application Spawns a Shell or Script Host | high | T1204.002, T1059.001 | `02_office_spawns_shell.yml` |
| 3 | Service ImagePath Written in the Registry | high | T1543.003 | `03_service_imagepath_change.yml` |
| 4 | WMI Event Subscription Created | high | T1546.003 | `04_wmi_event_subscription.yml` |
| 5 | Very Long DNS Query (Possible Tunnelling) | medium | T1071.004 | `05_dns_long_query.yml` |
| 6 | Remote Thread Created in LSASS | critical | T1055 | `06_remote_thread_to_lsass.yml` |
| 7 | Executable or DLL Written to a Temp or Public Path | medium | T1105 | `07_executable_written_to_temp.yml` |
| 8 | Sysmon Process Tampering Detected | critical | T1562.001 | `08_process_tampering.yml` |

## Rule details

### 1. LSASS Process Access with Credential-Dump Rights

A process opening a handle to lsass.exe with access rights that allow reading its memory. Mimikatz, ProcDump, Task Manager dumps and most credential theft tooling all produce this event. The access mask is the discriminator: 0x1010 and 0x1410 are the classic dump rights, 0x1fffff is a full-access handle.

- **Severity:** critical
- **ATT&CK:** T1003.001
- **Data required:** Sysmon EID 10 (ProcessAccess) with TargetImage and GrantedAccess; ProcessAccess is excluded in many default configs; enable it and tune by SourceImage
- **False positives:** Endpoint protection and EDR agents reading LSASS (allowlist by signed image path and hash); Backup software that dumps process memory (identify it once); Administrator taking a Task Manager dump during troubleshooting
- **Triage:**
  1. Identify SourceImage: a signed security product is a false positive, anything in a user-writable path is not.
  2. Check the parent of that process and whether a dump file was written (EID 11 .dmp in Temp).
  3. If it is not a known tool: isolate the host, reset the credentials of the user whose session was on it, and check for lateral movement from that host.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventID=10 TargetImage="*lsass.exe"
| search GrantedAccess="0x1010" OR GrantedAccess="0x1410" OR GrantedAccess="0x1438" OR GrantedAccess="0x143a" OR GrantedAccess="0x1fffff"
| table _time Computer SourceImage TargetImage GrantedAccess CallTrace
| sort -_time
```

### 2. Office Application Spawns a Shell or Script Host

Word, Excel, PowerPoint, Outlook or OneNote starting PowerShell, cmd, wscript, mshta or rundll32. A document that carries a macro or an exploit needs a child process to do anything useful, and this parent-child pair is the most durable signal of a malicious document - it survives changes in the payload.

- **Severity:** high
- **ATT&CK:** T1204.002, T1059.001
- **Data required:** Sysmon EID 1 (ProcessCreate) with ParentImage and Image; CommandLine and ParentCommandLine for the triage steps
- **False positives:** Signed Office add-ins that launch a helper process (allowlist by the exact child image path and signer); A macro-enabled template the business genuinely depends on (fix the template, not the rule)
- **Triage:**
  1. Read CommandLine: an encoded PowerShell blob or a URL is the payload; a plain path to a document is usually a template.
  2. Check the parent document name (ParentCommandLine) and whether it arrived by email in the last hour.
  3. If it is not a known add-in: isolate the host and pull the document for analysis.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventID=1
| search ParentImage="*\\winword.exe" OR ParentImage="*\\excel.exe" OR ParentImage="*\\powerpnt.exe" OR ParentImage="*\\outlook.exe" OR ParentImage="*\\onenote.exe"
| search Image="*\\powershell.exe" OR Image="*\\cmd.exe" OR Image="*\\wscript.exe" OR Image="*\\mshta.exe" OR Image="*\\rundll32.exe"
| table _time Computer User ParentImage Image CommandLine
| sort -_time
```

### 3. Service ImagePath Written in the Registry

A registry write to the ImagePath value of a service key. Services run as SYSTEM at boot, so pointing one at an attacker binary is durable persistence that survives reboots and often survives cleanup of the original foothold. Sysmon EID 13 records the write even when the service is never started.

- **Severity:** high
- **ATT&CK:** T1543.003
- **Data required:** Sysmon EID 13 (RegistryEvent SetValue) with TargetObject and Details; Image (the process doing the write), Details (the new value)
- **False positives:** Software installers and patching tools (they run as SYSTEM and write service keys; allowlist by Image and a maintenance window); Endpoint agents updating themselves
- **Triage:**
  1. Read Details: a path under Temp, ProgramData, Users or a UNC path is the malicious shape; a path under Program Files matching the service name is not.
  2. Check whether the service was started (System log 7045 or 7036) and what the binary did.
  3. If suspicious: stop and disable the service, quarantine the binary, and look for the same Image writing other services.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventID=13
| search TargetObject="*\\Services\\*\\ImagePath"
| table _time Computer Image TargetObject Details
| sort -_time
```

### 4. WMI Event Subscription Created

A permanent WMI event filter, consumer or binding. This is fileless persistence: a filter watches for a condition (a logon, a time, a process start) and a consumer runs a command when it fires. Nothing is written to disk and nothing appears in Run keys, which is why it is worth its own rule.

- **Severity:** high
- **ATT&CK:** T1546.003
- **Data required:** Sysmon EID 19 (WmiEventFilter), 20 (WmiEventConsumer), 21 (WmiEventConsumerToFilter); These are off in many default configs; the rule needs them on
- **False positives:** Management tooling that uses WMI subscriptions legitimately (SCCM and some monitoring agents do; allowlist by the creating Image); Sysadmin scripts left behind by a previous owner of the role
- **Triage:**
  1. Read the consumer: a CommandLineEventConsumer with an encoded PowerShell or a script path is malicious; ActiveScriptEventConsumer is almost always malicious.
  2. Identify the process that created the subscription (Image) and the user context.
  3. Remove the subscription, then check what else that user or process did.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational (EventID=19 OR EventID=20 OR EventID=21)
| table _time Computer EventID Image EventType Name Query Destination Consumer
| sort -_time
```

### 5. Very Long DNS Query (Possible Tunnelling)

A DNS query name longer than 52 characters before the first dot. Legitimate hostnames rarely get that long; DNS tunnelling and DNS-based exfiltration encode data in the leftmost label, which is exactly what this matches. It is a signal, not a verdict: CDN and telemetry hostnames can be long too.

- **Severity:** medium
- **ATT&CK:** T1071.004
- **Data required:** Sysmon EID 22 (DnsQuery) with QueryName and Image; The DNS client event collection option must be enabled in the Sysmon config
- **False positives:** Content delivery and telemetry hostnames with long hashed labels (allowlist the parent domain); Endpoint agents that encode a host identifier in the query
- **Triage:**
  1. Group by parent domain: one domain with hundreds of long queries is a tunnel; many domains with one query each is normal browsing.
  2. Check the volume and the record types: TXT and NULL records at volume are the classic tunnel.
  3. If it looks like a tunnel, identify the process making the queries and the data it has access to.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventID=22
| eval qlen=len(QueryName)
| where qlen>52
| rex field=QueryName "^(?<leftlabel>[^.]+)"
| stats count values(Image) as images by leftlabel QueryName
| sort -count
```

### 6. Remote Thread Created in LSASS

CreateRemoteThread into lsass.exe. Process injection into LSASS is how a lot of credential theft works without opening a read handle, and it is rare enough that any occurrence from a non-security product deserves a look at the host.

- **Severity:** critical
- **ATT&CK:** T1055
- **Data required:** Sysmon EID 8 (CreateRemoteThread) with SourceImage, TargetImage, StartAddress, StartModule; EID 8 is often excluded by default; enable it at least for lsass.exe targets
- **False positives:** Endpoint protection injecting its own module into LSASS (verify the SourceImage signature); Some authentication packages and smart-card middleware
- **Triage:**
  1. Check StartModule: a thread starting in an unbacked region (StartModule empty) is injected code.
  2. Verify the SourceImage signer; anything unsigned or in a user-writable path is malicious.
  3. Treat as credential compromise: isolate, reset the user's credentials, and review authentication from that host.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventID=8 TargetImage="*lsass.exe"
| table _time Computer SourceImage TargetImage StartAddress StartModule
| sort -_time
```

### 7. Executable or DLL Written to a Temp or Public Path

A PE file created under Temp, ProgramData or Users\Public. These are the directories malware uses because a normal user can write to them and they are not where software installs. A downloader writing its payload, a dropped DLL for sideloading and a script unpacking a tool all land here.

- **Severity:** medium
- **ATT&CK:** T1105
- **Data required:** Sysmon EID 11 (FileCreate) with TargetFilename and Image; Hashes are not in EID 11; follow up with EID 1 when the file executes
- **False positives:** Software that legitimately unpacks to Temp during install or update (allowlist by the installing Image); Developer tools and build agents that stage binaries in Temp
- **Triage:**
  1. Identify the writing process (Image): a browser or an Office app writing a .dll to Temp is the interesting case.
  2. Check whether the file was executed afterwards (EID 1 with that path) and what it did.
  3. Collect the file before deleting it; the hash is what makes it actionable.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventID=11
| search TargetFilename="*\\Temp\\*.exe" OR TargetFilename="*\\Temp\\*.dll" OR TargetFilename="*\\ProgramData\\*.exe" OR TargetFilename="*\\Users\\Public\\*.exe"
| table _time Computer Image TargetFilename
| sort -_time
```

### 8. Sysmon Process Tampering Detected

Sysmon EID 25 fires when a process image is replaced, locked or hijacked - process hollowing, herpaderping and similar techniques where a legitimate process ends up running attacker code. Sysmon makes this call itself, which makes the rule short and the signal unusually clean.

- **Severity:** critical
- **ATT&CK:** T1562.001
- **Data required:** Sysmon EID 25 (ProcessTampering) with Image and Type; Requires a reasonably recent Sysmon version (14+) and the event type enabled
- **False positives:** Some endpoint agents and packers trigger it on their own updates (verify the Image signer); Rare false positives from heavy software deployment tooling
- **Triage:**
  1. Read Type: 'Image is replaced' or 'Image is hijacked' on a system binary is the malicious case.
  2. Identify the process that performed the tampering and what it wrote to disk.
  3. Isolate the host; this technique is used to hide code, so assume the visible process is not what it claims to be.

```spl
index=windows sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventID=25
| table _time Computer Image Type User
| sort -_time
```
