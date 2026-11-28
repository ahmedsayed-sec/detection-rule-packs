# Google Cloud audit logs

Detections for Google Cloud audit logs: log sink and exclusion tampering, service account key creation, IAM grants of owner and editor, public bucket bindings, firewall rules opened to the internet, service account creation and bulk object reads.

Field names are the Cloud Logging LogEntry structure: `protoPayload.methodName`, `protoPayload.authenticationInfo.principalEmail`, `protoPayload.request`, `protoPayload.status.message`, `protoPayload.requestMetadata.callerIp`, `resource.type`. Method names follow the API surface (`google.logging.v2.ConfigServiceV2.DeleteSink`, `google.iam.admin.v1.CreateServiceAccountKey`, `SetIamPolicy`, `v1.compute.firewalls.insert`), which is what the audit log records; some services log the short form, so the rules match both where it is cheap to do so. Admin Activity audit logs are on by default; Data Access logs are off by default, so the bulk-read rule only works once they are enabled for Cloud Storage. Sourcetype names in the SPL follow the Splunk add-on conventions and vary by version.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Cloud Logging Sink Deleted or Weakened | critical | T1562.008 | `01_gcp_log_sink_deleted.yml` |
| 2 | Service Account Key Created | high | T1098.001 | `02_gcp_sa_key_created.yml` |
| 3 | IAM Grant of Owner or Editor | high | T1098.003 | `03_gcp_iam_owner_grant.yml` |
| 4 | Cloud Storage Bucket Made Public | high | T1530 | `04_gcp_public_bucket_binding.yml` |
| 5 | VPC Firewall Rule Opened to 0.0.0.0/0 | medium | T1562.007 | `05_gcp_firewall_open_ingress.yml` |
| 6 | New Service Account Created | medium | T1136.003 | `06_gcp_service_account_created.yml` |
| 7 | Bulk Cloud Storage Object Reads by One Principal | medium | T1530 | `07_gcp_bulk_object_read.yml` |

## Rule details

### 1. Cloud Logging Sink Deleted or Weakened

A log sink, bucket, exclusion or settings change that stops audit logs from reaching their destination. Deleting the sink that exports logs to the SIEM is how an attacker in a GCP project buys silence. Exclusions and updates matter as much as deletes: an exclusion filter that drops all admin activity achieves the same thing without deleting anything.

- **Severity:** critical
- **ATT&CK:** T1562.008
- **Data required:** Cloud Audit Logs, Admin Activity for logging.googleapis.com (on by default); protoPayload.methodName, protoPayload.authenticationInfo.principalEmail, protoPayload.request
- **False positives:** Deliberate logging re-architecture or cost reduction (change-ticketed, and should be followed by a create); Terraform apply that replaces a sink (delete followed by create in the same minute)
- **Triage:**
  1. Recreate the sink first, then investigate: a project with no export is a project with no history.
  2. Check what the caller did before and after, especially IAM changes and key creation.
  3. Read the exclusion filter in protoPayload.request: one that drops admin activity or all services is deliberate blinding.

```spl
index=gcp sourcetype=gcp:pubsub:message
| search "protoPayload.methodName"="google.logging.v2.ConfigServiceV2.DeleteSink" OR "protoPayload.methodName"="google.logging.v2.ConfigServiceV2.UpdateSink" OR "protoPayload.methodName"="google.logging.v2.ConfigServiceV2.DeleteBucket" OR "protoPayload.methodName"="google.logging.v2.ConfigServiceV2.UpdateExclusion"
| table _time "protoPayload.authenticationInfo.principalEmail" "protoPayload.methodName" "protoPayload.requestMetadata.callerIp" resource.labels.project_id
| sort -_time
```

### 2. Service Account Key Created

A new JSON key for a service account. Keys do not expire, are not tied to a person, and keep working after the creating account is disabled, which makes this the standard persistence step in GCP. Modern practice is Workload Identity Federation instead of keys, so a key creation in a mature project is worth a question even before it is suspicious.

- **Severity:** high
- **ATT&CK:** T1098.001
- **Data required:** Cloud Audit Logs, Admin Activity for iam.googleapis.com; protoPayload.request.name (the service account), protoPayload.authenticationInfo.principalEmail
- **False positives:** Migration of a legacy workload that cannot use Workload Identity yet (should be a planned, documented exception); Backup tooling that creates keys on a schedule (find it and replace it)
- **Triage:**
  1. Identify the service account and the caller; a key created for a highly privileged service account is the priority.
  2. Check whether the new key has been used: look for that key name in protoPayload.authenticationInfo.serviceAccountKeyName.
  3. Delete the key if unapproved and review what the account did with it; keys cannot be traced after deletion, so capture the evidence first.

```spl
index=gcp sourcetype=gcp:pubsub:message "protoPayload.methodName"="google.iam.admin.v1.CreateServiceAccountKey"
| table _time "protoPayload.authenticationInfo.principalEmail" "protoPayload.request.name" "protoPayload.requestMetadata.callerIp"
| sort -_time
```

### 3. IAM Grant of Owner or Editor

SetIamPolicy adding roles/owner or roles/editor to a principal. Editor covers almost every service in the project and Owner adds role management on top, so either one is a short path to full control of everything in the project. Grants made by a principal that has never done it before are the ones to look at first.

- **Severity:** high
- **ATT&CK:** T1098.003
- **Data required:** Cloud Audit Logs, Admin Activity for cloudresourcemanager.googleapis.com and iam.googleapis.com; protoPayload.request (the policy diff), protoPayload.authenticationInfo.principalEmail
- **False positives:** Project bootstrap or IaC pipeline that sets a known policy (pin to the pipeline's service account); Break-glass grant during an incident (ticketed and removed afterwards)
- **Triage:**
  1. Resolve the member in the binding to a person or service account and confirm it was them.
  2. Check what the newly privileged principal did next: key creation, bucket policy changes, instance creation.
  3. Revert the binding if unapproved, then hunt for other grants by the same caller across projects.

```spl
index=gcp sourcetype=gcp:pubsub:message "protoPayload.methodName"="*SetIamPolicy"
| search "protoPayload.request"="*roles/owner*" OR "protoPayload.request"="*roles/editor*"
| table _time "protoPayload.authenticationInfo.principalEmail" "protoPayload.requestMetadata.callerIp" "protoPayload.request"
| sort -_time
```

### 4. Cloud Storage Bucket Made Public

A bucket policy binding that grants access to allUsers or allAuthenticatedUsers. Public buckets are the most common cause of GCP data exposure, and the same call is what an attacker uses to stage stolen data for download without needing credentials. allAuthenticatedUsers is not safer: it means any Google account on the internet.

- **Severity:** high
- **ATT&CK:** T1530
- **Data required:** Cloud Audit Logs, Admin Activity for storage.googleapis.com; protoPayload.request (the new policy), protoPayload.resourceName (the bucket)
- **False positives:** Deliberate public hosting of static assets (allowlist the bucket and require it to hold only public content); Data-share bucket where a partner is granted access (use a specific principal, not allUsers)
- **Triage:**
  1. Identify the bucket and check whether it holds anything that is not meant to be public.
  2. Review object access logs since the change for downloads from unexpected countries or user agents.
  3. Revert the binding, then check the caller's other actions: a public bucket plus a key creation is staging for exfiltration.

```spl
index=gcp sourcetype=gcp:pubsub:message ("protoPayload.methodName"="storage.setIamPermissions" OR "protoPayload.methodName"="*SetIamPolicy")
| search "protoPayload.request"="*allUsers*" OR "protoPayload.request"="*allAuthenticatedUsers*"
| table _time "protoPayload.authenticationInfo.principalEmail" "protoPayload.resourceName" "protoPayload.request"
| sort -_time
```

### 5. VPC Firewall Rule Opened to 0.0.0.0/0

A firewall rule created or patched with an ingress source of 0.0.0.0/0. Combined with an SSH or RDP allow, it exposes the instances to the internet; combined with a database port it is a data breach waiting for a scanner. Attackers add these to reach a compromised instance after their first access path is closed.

- **Severity:** medium
- **ATT&CK:** T1562.007
- **Data required:** Cloud Audit Logs, Admin Activity for compute.googleapis.com; protoPayload.request (sourceRanges, allowed ports), protoPayload.resourceName
- **False positives:** Public load balancer health-check ranges added deliberately (those use Google's published ranges, not 0.0.0.0/0); Temporary debugging rule that was never removed
- **Triage:**
  1. Read the allowed ports: 22, 3389, 3306, 5432, 6379 to 0.0.0.0/0 is an exposure, not a change request.
  2. Check VPC flow logs for connections to the affected instances since the rule appeared.
  3. Confirm with the change owner and remove the rule if unapproved; a rule added right after a suspicious IAM change is escalation.

```spl
index=gcp sourcetype=gcp:pubsub:message ("protoPayload.methodName"="v1.compute.firewalls.insert" OR "protoPayload.methodName"="v1.compute.firewalls.patch")
| search "protoPayload.request"="*0.0.0.0/0*"
| table _time "protoPayload.authenticationInfo.principalEmail" "protoPayload.resourceName" "protoPayload.request"
| sort -_time
```

### 6. New Service Account Created

A service account created in the project. On its own this is routine automation; in context it is the first half of the key-based persistence pattern (create an identity nobody watches, then create a key for it). Read it together with the key creation rule.

- **Severity:** medium
- **ATT&CK:** T1136.003
- **Data required:** Cloud Audit Logs, Admin Activity for iam.googleapis.com; protoPayload.request.accountId, protoPayload.authenticationInfo.principalEmail
- **False positives:** Terraform or platform automation that creates service accounts per workload (pin to the pipeline identity); Onboarding a new application (change-ticketed)
- **Triage:**
  1. Check whether the same principal created a key for the new account within minutes: that pair is the pattern worth escalating.
  2. Review the roles granted to the new account; a fresh account with owner or editor is unusual.
  3. Confirm with the project owner that the account is expected.

```spl
index=gcp sourcetype=gcp:pubsub:message "protoPayload.methodName"="google.iam.admin.v1.CreateServiceAccount"
| table _time "protoPayload.authenticationInfo.principalEmail" "protoPayload.request.accountId" "protoPayload.requestMetadata.callerIp"
| sort -_time
```

### 7. Bulk Cloud Storage Object Reads by One Principal

A high number of storage.objects.get calls by one principal in a short window. Normal applications read what they need; a person or key pulling thousands of objects is either a backup that should be a job, or someone collecting data to take. Needs Data Access audit logs enabled for Cloud Storage, which are off by default.

- **Severity:** medium
- **ATT&CK:** T1530
- **Data required:** Cloud Audit Logs, Data Access for storage.googleapis.com (must be enabled per bucket or project); protoPayload.authenticationInfo.principalEmail, protoPayload.resourceName, protoPayload.requestMetadata.callerIp
- **Threshold:** `{"count": 500, "group_by": "protoPayload.authenticationInfo.principalEmail", "timeframe": "10m"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Backup or ETL job (identify it once and allowlist the service account); Analytics job reading a partitioned dataset (same treatment)
- **Triage:**
  1. Identify the principal: a service account is usually a job, a user account at 3am is not.
  2. Check where the reads came from and whether the same principal wrote or shared anything afterwards.
  3. Size the exposure: count distinct objects and the buckets involved, then check for a public binding or an external share.

```spl
index=gcp sourcetype=gcp:pubsub:message "protoPayload.methodName"="storage.objects.get"
| stats count dc('protoPayload.resourceName') as objects by "protoPayload.authenticationInfo.principalEmail" "protoPayload.requestMetadata.callerIp"
| where count>=500
| sort -count
```
