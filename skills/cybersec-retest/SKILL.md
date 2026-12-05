---
name: cybersec-retest
description: "Validate approved corrections and separately assess detection coverage."
---

# Detection and regression retest

1. Record the revision, evidence, control property and normal test identifier. Compare equivalent conditions before and after a change.
2. Use supplied synthetic events to check intended detection behavior and report telemetry gaps. Keep the application control and alerting result distinct.
3. Record which observations still require review. A missing scanner candidate alone does not close a finding.

## Reference material

- [Detection contract](references/detection-detection-contract.md)
- [Sigma and telemetry quality](references/detection-sigma-quality.md)
- [Forensic timeline](references/forensics-timeline.md)
- [Residual risk and retests](references/governance-evidence-reporting.md)
