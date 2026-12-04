# Defensive coverage map

Use a weakness identifier only when the observed behavior matches the definition. The identifier anchors the review to a policy or defensive property.

| Area | Review the defensive property | Verify with an ordinary regression | References |
| --- | --- | --- | --- |
| Object authorization | Resolve records within the authorized principal's tenant and ownership scope at the storage boundary | A fixture user receives their own record and is denied an unrelated fixture record | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) |
| Database access | Bind values separately from SQL syntax using the driver's query API | A name containing punctuation is stored and returned unchanged | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| Output encoding | Use automatic contextual escaping when emitting untrusted text | A plain-text fixture remains text in the rendered DOM | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) |
| External fetching | Give business workflows fixed service destinations and apply network egress policy outside the application | A test HTTP client sees requests only to the configured fixture service | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) |
| Secret handling | Keep credential material out of build inputs, logs, and version control | An inert secret sentinel is removed from the reported output | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| Path handling & uploads | Derive file destinations from controlled identifiers, confine canonical paths to a root, and isolate uploads | A traversal path, out-of-root symlink, or dangerous upload is rejected before write | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) · [CWE-434](https://cwe.mitre.org/data/definitions/434.html) |
| Command, code & template execution | Avoid shell/eval sinks, pass explicit argument arrays with `--`, and pass untrusted text only as bound template data | Metacharacters, leading-hyphen args, and template expressions stay literal data | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) · [CWE-94](https://cwe.mitre.org/data/definitions/94.html) · [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html) |
| Deserialization, XXE & parsers | Use data-only formats with strict schemas, block prototype keys, and disable XML DTD/external entities | `__proto__` keys and XML `DOCTYPE` entity fixtures are rejected with zero side effects | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) · [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) · [CWE-611](https://cwe.mitre.org/data/definitions/611.html) |
| Browser & origin boundaries | Enforce exact-match CORS allowlists, CSRF protection, `frame-ancestors`/CSP, and exact `postMessage` origin checks | Untrusted/spoofed origins and cross-site state changes without CSRF controls are denied | [CWE-942](https://cwe.mitre.org/data/definitions/942.html) · [CWE-352](https://cwe.mitre.org/data/definitions/352.html) · [CWE-601](https://cwe.mitre.org/data/definitions/601.html) |
| APIs, business logic & concurrency | Enforce schema allowlists (no mass assignment), rate/complexity limits, atomic transactions, and signed webhook replay windows | Concurrent double-spend, out-of-order state jumps, and tampered/replayed webhooks fail closed | [CWE-915](https://cwe.mitre.org/data/definitions/915.html) · [CWE-840](https://cwe.mitre.org/data/definitions/840.html) · [CWE-362](https://cwe.mitre.org/data/definitions/362.html) · [CWE-770](https://cwe.mitre.org/data/definitions/770.html) |
| Authentication, DB & PII hygiene | Use Argon2id/scrypt, single-use hashed recovery tokens, session rotation, DB RLS/least privilege, and redacted error/log output | Prior sessions invalidate on reset, runtime DB role cannot read cross-tenant rows, and logs redact sentinels | [CWE-287](https://cwe.mitre.org/data/definitions/287.html) · [CWE-284](https://cwe.mitre.org/data/definitions/284.html) · [CWE-532](https://cwe.mitre.org/data/definitions/532.html) |
| CI, supply chain & agent trust | Pin CI actions by SHA, isolate `pull_request_target`, keep untrusted text out of LLM instructions/outputs, and cap agency/budgets | Untrusted report text or LLM output never enters privileged tool arguments or unescaped sinks | [OWASP LLM Top 10 (2025)](https://genai.owasp.org/llm-top-10/) · [GitHub Actions hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions) |
| Cloud, IaC & containers | Review resolved policy, IMDSv2, least-privilege IAM, serverless state isolation, and public-access inventory | Compare declared before and after controls and inspect runtime evidence separately | [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) |

See the [Master security assessment roadmap](security-roadmap.md) for the end-to-end Phase 0 discovery, STRIDE threat-modeling, and multi-layer verification workflow.

The scope of a replay is its fictional event stream. Run the replay-demo command to observe how repeated denials produce an alert while a telemetry outage produces a separate coverage gap. The fixture does not exercise a deployed detector.

## Measure what the review actually covered

Run the capability inventory and then assess a project-specific ledger:

```sh
python3 -m open_security_agent coverage
python3 -m open_security_agent coverage coverage-ledger.json --scope examples
```

The first command separates built-in checks, report imports, and review areas. The second reports reviewer-declared status for the explicitly named revision and scope. Missing baseline areas are `not-reviewed`. Use `pending` for work identified but blocked or incomplete and `out-of-scope` only with a reason. Review changes in scope alongside changes in results. Use IDs such as `custom-billing-proration` for new application-specific areas.

A `reviewed` entry requires a reason, at least one evidence reference with SHA-256 and JSON pointer, and a method beyond scanner intake. Reference an evidence manifest if your locator is a source line or deployment record. The command checks the ledger structure. It does not read artifacts named by the ledger, assess evidence completeness, or determine that the reviewed area is free of vulnerabilities. Keep ledgers and source reports with the owning team.

For web verification, map review work to versioned requirements and use complementary evidence from source, configuration, runtime and tests. Re-evaluate the affected areas after code changes, dependency updates, new advisories or newly understood threats.

[OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) · [OWASP Web Security Testing Guide](https://wstg.owasp.org/) · [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final)
