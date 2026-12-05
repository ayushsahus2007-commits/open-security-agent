---
name: cybersec-audit
description: "Plan local security reviews and report findings, scope, and uncertainty."
---

# Evidence-led security review

1. Identify the revision, entry points, changed code and artifact scope. Record reviewed, pending, and out-of-scope surfaces.
2. Trace the relevant path, identify the actual control and record a source line or report pointer. Explain the possible consequence and the strongest competing explanation.
3. Have a second pass re-read the evidence. If the control path or outcome is missing, keep the finding unresolved. Deliver a minimal mitigation and a defensive acceptance test.
4. Use the local coverage ledger validator to check document structure. It does not assess whether a security conclusion is true.

## Reference material

- [Residual risk and retests](references/governance-evidence-reporting.md)
- [Evidence reconciliation](references/governance-vulnerability-triage.md)
- [Root-cause analysis](references/research-root-cause.md)
- [Coverage ledger](references/coverage.md)
