# Kubernetes and containers (API audit logs)

Detections for the Kubernetes API server audit log: secret reads at volume, exec into a pod, privileged pods, hostPath mounts, cluster-admin bindings, service account token requests, unauthenticated access that succeeded, and workloads created in kube-system.

Field names are the `audit.k8s.io/v1` Event structure: `verb`, `user.username`, `objectRef.resource`, `objectRef.subresource`, `objectRef.namespace`, `objectRef.name`, `requestURI`, `responseStatus.code`, `sourceIPs`. The rules that inspect the submitted object (`requestObject`) need the audit level set to `Request` or `RequestResponse` for those resources; at the default `Metadata` level the object body is not recorded and those rules will not fire. Audit logging itself has to be enabled with a policy that covers these resources - a cluster with no audit policy writes nothing for any of this. Sourcetype names in the SPL assume a collector that forwards the API server audit JSON; adjust to your pipeline.

Part of [detection-rule-packs](../README.md). Every rule is a Sigma-format YAML file with extra `x_` fields for the data sources, triage steps and a native Splunk SPL version. Test events are in `samples.jsonl`. These are lab-tested rules, not tuned against production traffic.

| # | Rule | Severity | ATT&CK | File |
|---|------|----------|--------|------|
| 1 | Kubernetes Secret Reads at Volume | high | T1552.007 | `01_secret_read_burst.yml` |
| 2 | Command Executed Inside a Pod | high | T1609 | `02_pod_exec_shell.yml` |
| 3 | Privileged Pod Created | critical | T1610 | `03_privileged_pod_created.yml` |
| 4 | Pod Mounting a Host Path | high | T1611 | `04_hostpath_mount.yml` |
| 5 | Binding to cluster-admin Created | critical | T1098 | `05_cluster_admin_binding.yml` |
| 6 | Service Account Token Requested | medium | T1528 | `06_service_account_token_request.yml` |
| 7 | Unauthenticated Kubernetes API Request Succeeded | high | T1190 | `07_anonymous_api_access_success.yml` |
| 8 | Workload Created in kube-system | high | T1610 | `08_kube_system_workload.yml` |

## Rule details

### 1. Kubernetes Secret Reads at Volume

A user or service account reading many secrets in a short window. Reading one secret is what an application does at start-up; listing or reading across namespaces is what someone does after they get a token and go looking for credentials. Kubernetes secrets are base64, not encrypted at rest by default, so a read is a plaintext credential.

- **Severity:** high
- **ATT&CK:** T1552.007
- **Data required:** Kubernetes API audit log with Metadata level or above (secrets are audited at Metadata by default in most policies); user.username, objectRef.namespace, verb, sourceIPs
- **Threshold:** `{"count": 20, "group_by": "user.username", "timeframe": "5m"}` (Sigma base rule matches the single event; the count logic is in the SPL)
- **False positives:** Operators, backup agents and GitOps controllers that legitimately read many secrets (allowlist the service account); A deployment roll-out that mounts every secret in the namespace
- **Triage:**
  1. Identify the identity: a controller service account is normal, a human user or a pod's default service account reading across namespaces is not.
  2. Check whether the reads returned 200 (the secret was handed over) and where the request came from.
  3. If unexpected: rotate the secrets that were read, and look for the token that was used to make the calls.

```spl
index=k8s sourcetype=k8s:audit objectRef.resource=secrets (verb=get OR verb=list)
| stats count dc(objectRef.namespace) as namespaces values(objectRef.name) as secrets by user.username
| where count>=20
| sort -count
```

### 2. Command Executed Inside a Pod

A create on the pods/exec subresource: someone ran a command in a running container. Developers do this constantly during debugging, which is why the rule needs context rather than suppression - but it is also the standard way an attacker with a token moves from an API credential to a shell in the workload. The command itself is in requestURI as query parameters.

- **Severity:** high
- **ATT&CK:** T1609
- **Data required:** Kubernetes API audit log with Metadata level; objectRef.namespace, objectRef.name, user.username, requestURI (contains command= and the command), sourceIPs
- **False positives:** Developer debugging sessions (correlate with who is on shift and whether the namespace is production); Platform tooling that execs into pods to collect diagnostics
- **Triage:**
  1. Read requestURI: a shell with a download or a base64 blob is not debugging.
  2. Identify the user and whether they have any business in that namespace.
  3. Check what the process did inside the pod: image, mounts, and whether it reached the cloud metadata endpoint or the service account token.

```spl
index=k8s sourcetype=k8s:audit objectRef.subresource=exec verb=create
| table _time user.username objectRef.namespace objectRef.name requestURI sourceIPs
| sort -_time
```

### 3. Privileged Pod Created

A pod created with securityContext.privileged: true. A privileged container has the host's capabilities and device access, so it is a container escape waiting to happen: mount the host filesystem and you are root on the node. Almost nothing legitimate needs it outside of node-level agents, which run as DaemonSets from a known identity.

- **Severity:** critical
- **ATT&CK:** T1610
- **Data required:** Kubernetes API audit log at Request or RequestResponse level for pods (the object body is needed); requestObject, user.username, objectRef.namespace
- **False positives:** Node-level agents (CNI, storage, monitoring) deployed as privileged DaemonSets (allowlist by namespace and service account); GPU or device-plugin workloads that genuinely need device access
- **Triage:**
  1. Identify who created the pod and in which namespace; a human user creating a privileged pod is the case to stop.
  2. Check the image and the mounts: hostPath / and privileged together is a full node compromise.
  3. Delete the pod if it was not approved, then check the node for what the container did.

```spl
index=k8s sourcetype=k8s:audit objectRef.resource=pods verb=create
| search requestObject="*\"privileged\":true*"
| table _time user.username objectRef.namespace requestObject sourceIPs
| sort -_time
```

### 4. Pod Mounting a Host Path

A pod that mounts a directory from the node. hostPath is how a container reads or writes the host: /var/run/docker.sock gives control of every container, /etc gives the node's credentials, / gives everything. Combined with a privileged container it is the textbook escape, and on its own it is still a way to persist on the node.

- **Severity:** high
- **ATT&CK:** T1611
- **Data required:** Kubernetes API audit log at Request or RequestResponse level for pods; requestObject, user.username, objectRef.namespace
- **False positives:** Node agents that mount /var/log, /proc or the container runtime socket by design (allowlist the DaemonSet identity); Storage plugins that mount device paths
- **Triage:**
  1. Read the hostPath value: /var/run/docker.sock, /etc, /root and / are the dangerous ones.
  2. Check whether the pod is also privileged, and what image it runs.
  3. Remove the workload if unapproved, then inspect the node for changes made through the mount.

```spl
index=k8s sourcetype=k8s:audit objectRef.resource=pods verb=create
| search requestObject="*hostPath*"
| table _time user.username objectRef.namespace requestObject
| sort -_time
```

### 5. Binding to cluster-admin Created

A ClusterRoleBinding created that references cluster-admin. It grants full control of the cluster to whoever is bound, and it is the persistence step after any foothold that can create RBAC objects. There is no legitimate reason for this to happen interactively on a running cluster.

- **Severity:** critical
- **ATT&CK:** T1098
- **Data required:** Kubernetes API audit log at Request or RequestResponse level for clusterrolebindings; requestObject (subjects and roleRef), user.username, sourceIPs
- **False positives:** Cluster bootstrap and GitOps applying the platform's own bindings (allowlist the pipeline identity and the change window); Break-glass access during an incident (ticketed, removed afterwards)
- **Triage:**
  1. Read the subjects: a binding to a human user or an unfamiliar service account is the case to stop.
  2. Check what that identity did next, especially secret reads and pod creation.
  3. Delete the binding if unapproved and review every action by the creating identity in the last hour.

```spl
index=k8s sourcetype=k8s:audit objectRef.resource=clusterrolebindings (verb=create OR verb=patch)
| search requestObject="*cluster-admin*"
| table _time user.username requestObject sourceIPs
| sort -_time
```

### 6. Service Account Token Requested

A create on serviceaccounts/token, the TokenRequest API. Anyone who can do this can mint a bearer token for a service account - including a more privileged one - and use it from anywhere. It is how a pod-level foothold becomes an API-level foothold, and how an attacker keeps access after the original pod is gone.

- **Severity:** medium
- **ATT&CK:** T1528
- **Data required:** Kubernetes API audit log with Metadata level; user.username, objectRef.name (the service account), objectRef.namespace, sourceIPs
- **False positives:** Legitimate controllers and CI jobs that mint tokens for short-lived access (allowlist by identity); Vault or secret-injection agents using the TokenRequest flow
- **Triage:**
  1. Compare the requesting identity with the requested service account: a workload minting a token for a cluster-admin service account is escalation.
  2. Check where the token was used from (sourceIPs of later requests by that service account).
  3. Revoke the token by deleting the pod or rotating the service account, and review the requested account's permissions.

```spl
index=k8s sourcetype=k8s:audit objectRef.resource=serviceaccounts objectRef.subresource=token verb=create
| table _time user.username objectRef.namespace objectRef.name sourceIPs
| sort -_time
```

### 7. Unauthenticated Kubernetes API Request Succeeded

A request from system:anonymous that the API server allowed. Anonymous access is only possible when it has been enabled and RBAC has been granted to the system:unauthenticated group - usually by accident, sometimes deliberately. Whatever was reachable is exposed to the internet.

- **Severity:** high
- **ATT&CK:** T1190
- **Data required:** Kubernetes API audit log with Metadata level; user.username, requestURI, verb, sourceIPs, responseStatus.code
- **False positives:** Health and readiness endpoints intentionally exposed (they should be the only anonymous-allowed paths); A misconfigured load balancer health check that reaches the API
- **Triage:**
  1. Read requestURI: a discovery call is someone probing, a read of secrets or pods is an exposure.
  2. Check whether anonymous auth is enabled and what the system:unauthenticated binding allows.
  3. Close anonymous access, then review the source IP for other activity against the cluster.

```spl
index=k8s sourcetype=k8s:audit user.username=system:anonymous responseStatus.code<300
| table _time verb requestURI sourceIPs responseStatus.code
| sort -_time
```

### 8. Workload Created in kube-system

A pod, deployment or DaemonSet created in the kube-system namespace. kube-system holds the control-plane components; a workload placed there is either a mistake or an attempt to run with the privileges and tolerations the system components get, and to hide among them.

- **Severity:** high
- **ATT&CK:** T1610
- **Data required:** Kubernetes API audit log with Metadata level; user.username, objectRef.resource, objectRef.name, requestObject
- **False positives:** Cluster add-ons installed by the platform pipeline (allowlist the pipeline service account); CNI, CSI and monitoring DaemonSets applied during cluster build
- **Triage:**
  1. Identify the creator: the platform pipeline is expected, a human user or a workload's service account is not.
  2. Read the pod spec for privileged, hostPath, hostNetwork and tolerations.
  3. Remove the workload if unapproved and check what it did while it ran.

```spl
index=k8s sourcetype=k8s:audit objectRef.namespace=kube-system verb=create (objectRef.resource=pods OR objectRef.resource=daemonsets OR objectRef.resource=deployments)
| table _time user.username objectRef.resource objectRef.name sourceIPs
| sort -_time
```
