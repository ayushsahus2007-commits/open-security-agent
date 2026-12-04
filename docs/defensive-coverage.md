# Defensive coverage map

Use a weakness identifier only when the observed behavior matches the definition. The identifier anchors the review to a policy or defensive property.

| Area | Review the defensive property | Verify with an ordinary regression | References |
| --- | --- | --- | --- |
| Object authorization | Resolve records within the authorized principal's tenant and ownership scope at the storage boundary | A fixture user receives their own record and is denied an unrelated fixture record | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) |
| Database access | Bind values separately from SQL syntax using the driver's query API | A name containing punctuation is stored and returned unchanged | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| Output encoding | Use automatic contextual escaping when emitting untrusted text | A plain-text fixture remains text in the rendered DOM | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) |
| External fetching | Give business workflows fixed service destinations and apply network egress policy outside the application | A test HTTP client sees requests only to the configured fixture service | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) |
| Secret handling | Keep credential material out of build inputs, logs, and version control | An inert secret sentinel is removed from the reported output | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| Path handling | Derive file destinations from controlled identifiers and restrict file operations to a defined root | A fixture outside the declared directory is rejected | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) |
| CI and agent trust | Keep untrusted text out of instructions, make tool arguments declarative, and limit the job's authority | An inert request written in a scanner report never appears in normalized decision fields | [GitHub Actions hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions) |
| Cloud and containers | Review resolved policy, workload identity, isolation, and public-access inventory | Compare declared before and after controls and inspect runtime evidence separately | [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) |

The scope of a replay is its fictional event stream. Run the replay-demo command to observe how repeated denials produce an alert while a telemetry outage produces a separate coverage gap. The fixture does not exercise a deployed detector.
