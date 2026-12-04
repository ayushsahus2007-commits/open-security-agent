# Evidence and retest

## Stable checkpoint files

Use a fresh run directory for each review. The shell example creates one on Kali. Copy the effective artifact privately and run these commands from the Open Security Agent checkout.

```bash
mkdir -p .open-security-agent-runs
run=$(mktemp -d .open-security-agent-runs/review.XXXXXX)
python3 -m open_security_agent review examples/before/pod.json > "$run/before.json" &&
python3 -m open_security_agent review examples/after/pod.json > "$run/after.json" &&
python3 -m open_security_agent compare "$run/before.json" "$run/after.json" > "$run/changes.json" &&
cat "$run/changes.json"
```

`compare` takes two **review reports**. Each contains the input hash and resource identity. Record the repository revision and environment alongside them. A changed hash identifies changed bytes. It does not authenticate the collector. Keep review artifacts outside the public history.

## Kubernetes checks

The review accepts one Linux Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job or CronJob in JSON. Templates are unwrapped by kind. Omitted namespace is interpreted as `default`; compare files from the same deployment context. App, init and ephemeral containers are checked. Five rules are implemented: privileged, allowPrivilegeEscalation, runAsNonRoot, hostNetwork and hostPID. The first two concern individual containers. runAsNonRoot can be inherited from the pod. The last two are pod-level settings.

Explicit matching values are `pass`. Opposite declarations are `review`. Absent fields are `unresolved` even when a runtime default may be safe. This conservative profile reviews declarations and covers a subset of the Pod Security Standards. It does not simulate admission or certify a running cluster. A removed or renamed container is `not-comparable`. A `review → pass` transition for the same ID is a `corrected-declaration`.

[Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) · [Security context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)

## SARIF 2.1.0 input profile

Import a local report from your established code scanner with `python3 -m open_security_agent sarif FILE.sarif`. The output preserves run/result pointer, tool, rule, reported level, suppression presence and first relative location. Indirect artifact indices and driver rule indices are supported. Other URIs and unknown locations remain unresolved. Suppressed findings remain visible with their flag. Messages, snippets and code flows are excluded. The importer never retrieves a URI. If the report uses extension rule tables, external properties, secondary locations or base URI resolution, reopen the source report for complete context. Treat results as sensitive project metadata.

[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)

## Coverage beyond the automations

Use the [coverage ledger](../skills/cybersec-auditoria/references/cobertura.md) for manual review of APIs, authentication, storage, pipelines and other surfaces. Validate the resulting ledger with `python3 skills/cybersec-auditoria/scripts/validar_registro.py REGISTRO.json`. A complete ledger describes reviewed, pending and excluded surfaces. Source-code coverage, deployment coverage and observed runtime effects are separate claims.
