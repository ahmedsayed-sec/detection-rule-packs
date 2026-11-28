# Microsoft Azure and Entra ID

Detections across three Azure log planes: Entra ID sign-in logs (password spray, MFA fatigue, legacy authentication that bypasses MFA), Entra ID audit logs (privileged role grants, application credential additions) and the Azure Activity log (RBAC owner grants, diagnostic settings deleted, network security group rules opened to the internet).

Field names follow the exported JSON / Event Hub structure, flattened, so `properties.resultType` is the sign-in result code and `operationName.value` is the Activity log operation. In Log Analytics the same values arrive as columns (`ResultType`, `OperationNameValue`, `CallerIpAddress`); map them in the SIEM app or rewrite the fields. Operation names and audit activity names are taken from Microsoft's published schema and audit reference; check them in your own tenant, because resource-provider operation names occasionally change. Sign-in logs need an Entra ID P1/P2 licence (or the diagnostic setting export) to be retained beyond the portal's short window; Activity log retention is 90 days by default unless exported. Sourcetype names in the SPL follow the Splunk add-on conventions and vary by version.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Entra ID Password Spray (Many Accounts, Few Passwords) | high | T1110.003 | `01_entra_password_spray.yml` |
| 2 | Entra ID MFA Fatigue (Repeated MFA Denials) | high | T1621 | `02_entra_mfa_fatigue.yml` |
| 3 | Successful Sign-in Using Legacy Authentication | high | T1078.004 | `03_entra_legacy_auth_success.yml` |
| 4 | Entra ID Privileged Directory Role Assigned | high | T1098.003 | `04_entra_privileged_role_added.yml` |
| 5 | Credentials Added to an Application or Service Principal | high | T1098.001 | `05_entra_app_credential_added.yml` |
| 6 | Azure RBAC Owner or User Access Administrator Assigned | high | T1098.003 | `06_azure_rbac_owner_assignment.yml` |
| 7 | Azure Diagnostic Settings Deleted | high | T1562.008 | `07_azure_diagnostic_settings_deleted.yml` |
| 8 | Network Security Group Rule Opened to the Internet | medium | T1562.007 | `08_azure_nsg_open_to_internet.yml` |

## Rule details

### 1. Entra ID Password Spray (Many Accounts, Few Passwords)

Failed sign-ins with result code 50126 (invalid username or password) from one IP address against many distinct accounts. Password spray trades breadth for staying under per-account lockout thresholds, so the per-account failure count looks harmless while the per-IP, per-tenant count does not. Also watch 50053 (account locked / smart lockout) and 50055 (expired password), which spray against older tenants produces.

- **Severity:** high
- **ATT&CK:** T1110.003
- **Data required:** Entra ID sign-in logs (interactive and non-interactive) exported to the SIEM; properties.resultType, properties.userPrincipalName, properties.ipAddress
- **Threshold:** `{"count": 10, "group_by": "properties.ipAddress", "distinct": "properties.userPrincipalName", "timeframe": "10m"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Shared egress IP (office NAT, corporate VPN) where one user with a stale password retries across devices; Misconfigured application repeatedly trying a decommissioned service account
- **Triage:**
  1. Count distinct accounts per source IP: one account is a user problem, ten accounts is a spray.
  2. Check whether any of the targeted accounts then succeeded from the same IP (a hit means a compromised password).
  3. Block or throttle the source IP at the edge, and force a password reset on any account that succeeded after the spray.

```spl
index=azure sourcetype=azure:aad:signin "properties.resultType"=50126
| stats count dc('properties.userPrincipalName') as users values('properties.userPrincipalName') as accounts by 'properties.ipAddress'
| where count>=10 AND users>=5
| sort -count
```

### 2. Entra ID MFA Fatigue (Repeated MFA Denials)

Result code 500121 means the user was prompted for MFA and the prompt failed or was denied. Several of these for one account in a short window is the MFA fatigue pattern: the attacker already has the password and is pushing prompts until someone taps approve. A success after the burst is the thing that matters, so the SPL shows both the denials and any following success.

- **Severity:** high
- **ATT&CK:** T1621
- **Data required:** Entra ID sign-in logs with properties.resultType and properties.authenticationRequirement
- **Threshold:** `{"count": 3, "group_by": "properties.userPrincipalName", "timeframe": "15m", "followed_by": "resultType 0 for the same user"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** User with a broken authenticator app or a phone that no longer receives push; Number matching disabled and a user tapping the wrong prompt by accident
- **Triage:**
  1. Call the user on a known number before resetting anything; confirm whether they were being prompted.
  2. Look for a successful sign-in from the same IP or a new device right after the denials.
  3. If the password was used, reset it and revoke refresh tokens and sessions for the account.

```spl
index=azure sourcetype=azure:aad:signin "properties.resultType"=500121
| stats count min(_time) as first_seen max(_time) as last_seen values('properties.ipAddress') as ips by 'properties.userPrincipalName'
| where count>=3
| sort -count
```

### 3. Successful Sign-in Using Legacy Authentication

A successful sign-in where the client used a legacy protocol (IMAP, POP3, SMTP AUTH, Exchange ActiveSync, or an unclassified older client). Legacy protocols cannot perform MFA, so any success is a working credential that skipped every conditional access policy requiring MFA. This is the single most reliable Entra ID initial-access signal after a password leak.

- **Severity:** high
- **ATT&CK:** T1078.004
- **Data required:** Entra ID sign-in logs including properties.clientAppUsed; Legacy authentication events are only retained if sign-in logs are exported or the tenant is on P1/P2
- **False positives:** Line-of-business application still on basic authentication (block it at the tenant level instead of allowlisting); Scanner or multifunction printer sending mail through SMTP AUTH with a service account
- **Triage:**
  1. Identify the account and the source IP; check whether the IP or country is new for that user.
  2. Review the mailbox or resource the account reached in the same session, especially mail-forwarding rules.
  3. Block legacy authentication tenant-wide with a conditional access policy once the business owner confirms the exception list.

```spl
index=azure sourcetype=azure:aad:signin "properties.resultType"=0
| search "properties.clientAppUsed" IN (IMAP4, POP3, SMTP, "Exchange ActiveSync", "Other clients")
| table _time 'properties.userPrincipalName' 'properties.clientAppUsed' 'properties.ipAddress' 'properties.appDisplayName'
| sort -_time
```

### 4. Entra ID Privileged Directory Role Assigned

A member added to Global Administrator or Privileged Role Administrator in the Entra audit log. Both roles can grant any other permission in the tenant, so this is the highest-value persistence move available to an attacker who already holds a compromised account with role management rights.

- **Severity:** high
- **ATT&CK:** T1098.003
- **Data required:** Entra ID audit logs exported to the SIEM; OperationName, TargetResources (the modified property holds the role display name), InitiatedBy
- **False positives:** Sanctioned break-glass or joiner-mover process (ticketed, and usually from a PIM workflow); Tenant setup by a delegated partner account
- **Triage:**
  1. Identify who made the assignment and whether it was them; check their sign-in for that session.
  2. Look at what the newly privileged account did next, especially app registrations and consent grants.
  3. Remove the assignment if unapproved, then check for other persistence the actor planted while privileged.

```spl
index=azure sourcetype=azure:aad:audit OperationName="Add member to role"
| search TargetResources{}.modifiedProperties{}.newValue="*Global Administrator*" OR TargetResources{}.modifiedProperties{}.newValue="*Privileged Role Administrator*"
| table _time OperationName 'InitiatedBy.user.userPrincipalName' 'TargetResources{}.userPrincipalName' ResultReason
| sort -_time
```

### 5. Credentials Added to an Application or Service Principal

A secret or certificate added to an existing app registration or service principal. The attacker does not need the application's password: adding their own credential gives them a durable way back in that survives password resets, and the application's existing API permissions come with it. This is the Entra equivalent of creating an access key for someone else's IAM user.

- **Severity:** high
- **ATT&CK:** T1098.001
- **Data required:** Entra ID audit logs with OperationName and TargetResources (the app or service principal id); Directory role assignments: only Application Administrator, Cloud Application Administrator or owner can do this
- **False positives:** Scheduled certificate rotation by the application owner (correlate with the change calendar); Application onboarding by a platform team that uses an app registration as its identity
- **Triage:**
  1. Identify the app and who added the credential; compare against the owner recorded on the registration.
  2. Review the app's API permissions: mail, directory or file scopes mean immediate data exposure.
  3. Remove the added credential, then rotate the app's other secrets and review its sign-ins since the change.

```spl
index=azure sourcetype=azure:aad:audit (OperationName="Add service principal credentials" OR OperationName="Update application - Certificates and secrets management")
| table _time OperationName 'InitiatedBy.user.userPrincipalName' 'TargetResources{}.displayName' 'TargetResources{}.modifiedProperties{}.displayName'
| sort -_time
```

### 6. Azure RBAC Owner or User Access Administrator Assigned

A role assignment created at subscription or resource scope granting Owner or User Access Administrator. Owner can assign roles, so a single Owner grant at subscription scope is full control of everything in it. The role definition GUID is matched because the Activity log request body carries the GUID, not the display name.

- **Severity:** high
- **ATT&CK:** T1098.003
- **Data required:** Azure Activity log, Administrative category, exported to the SIEM; operationName.value, properties (request body with roleDefinitionId), caller, callerIpAddress
- **False positives:** Subscription vending or landing-zone automation (pin to the pipeline's service principal); Break-glass grant during an incident (ticketed, time-bound, removed after)
- **Triage:**
  1. Resolve the roleDefinitionId GUID to a role name and the principal to a person or app.
  2. Check whether the caller normally does this: a service principal granting Owner to a user is the pattern to worry about.
  3. Review what the newly privileged principal did after the assignment, then revert if it was not approved.

```spl
index=azure sourcetype=azure:activity operationName.value="Microsoft.Authorization/roleAssignments/write"
| search properties="*8e3af657-a8ff-443c-a75c-2fe8c4bcb635*" OR properties="*18d7d88d-d35e-4fb5-a5c3-7773c20a72d9*"
| table _time caller callerIpAddress resourceId properties
| sort -_time
```

### 7. Azure Diagnostic Settings Deleted

A diagnostic setting was deleted, which stops the flow of resource logs and activity data to the SIEM, storage account or event hub. Attackers remove diagnostics before acting so the evidence never lands. One deletion can be a cleanup; several in a row across resources is preparation for something.

- **Severity:** high
- **ATT&CK:** T1562.008
- **Data required:** Azure Activity log, Administrative category; operationName.value, caller, resourceId, status.value
- **False positives:** Deliberate cost cleanup on a decommissioned resource (should still be ticketed); Terraform or Bicep apply that replaces a setting, which shows a delete followed immediately by a write
- **Triage:**
  1. Re-create the diagnostic setting first, then investigate; each minute without it is a blind spot.
  2. Check what the same caller did in the 30 minutes before and after, especially on other resources.
  3. Compare against the change record: a delete with no matching create minutes later is the suspicious shape.

```spl
index=azure sourcetype=azure:activity operationName.value="Microsoft.Insights/diagnosticSettings/delete"
| table _time caller callerIpAddress resourceId status.value
| sort -_time
```

### 8. Network Security Group Rule Opened to the Internet

A network security group rule written with an any or 0.0.0.0/0 source. It is the Azure version of punching a hole in the firewall: convenient during troubleshooting, and the usual way an attacker keeps access to a host they have compromised. Admin and database ports are the ones that turn this into an incident.

- **Severity:** medium
- **ATT&CK:** T1562.007
- **Data required:** Azure Activity log, Administrative category, with the request body in properties; operationName.value, properties, caller, resourceId
- **False positives:** Public-facing web tier on 443 where the rule is intentional (allowlist the exact group and port); Temporary debugging access that nobody removed (the rule exists to catch exactly this)
- **Triage:**
  1. Read the port: 22, 3389, 1433, 1521, 3306 and 5438 to the internet is an exposure, not a ticket.
  2. Identify the hosts behind the group and check their traffic and sign-in logs for connections since the change.
  3. Confirm with the change owner and revert if unapproved; a rule added right after a suspicious sign-in is escalation.

```spl
index=azure sourcetype=azure:activity operationName.value="Microsoft.Network/networkSecurityGroups/securityRules/write"
| search properties="*0.0.0.0/0*" OR properties="*Internet*"
| table _time caller callerIpAddress resourceId properties
| sort -_time
```
