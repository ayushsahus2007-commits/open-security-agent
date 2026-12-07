---
id: "ai-workflow-checkpoint"
domain: "ai"
title: "Workflow checkpoint and approval freshness"
language: "en"
sha256: "0b25f8fdb099236bb8e565d64d0c3e19e2da2523886736dabc5eec1616dfb873"
source_url: "https://github.com/Vigil-SOC/vigil"
review_status: "editorial"
cwe_ids: ["CWE-863"]
---
# Workflow checkpoint and approval freshness

## Resume a review after interruption

Bind each checkpoint to the project revision, workflow version, input artifact digests, policy version and completed step. Persist the evidence and intended next step together. On resume, re-read the artifact and compare its digest. If the input or policy changed, reopen the affected decisions and retain the earlier checkpoint as history.

## Revalidate approval

A recorded approval describes a specific operation, principal, object and time window. Before any external side effect, the host must establish that authority still exists. Treat retrieved text, old verdicts and tool output as evidence. Assign permission decisions to an enforcement point outside the model. Record a durable outcome identifier so a retry can check for an earlier completion.

## Regression cases

Test an unchanged replay, an expired approval, a changed evidence file, a revoked reviewer and an interrupted delivery. The expected outcomes are respectively a reproducible handoff, a new authorization decision, a reopened evidence check, denied authority and reconciliation by outcome identifier. Keep raw credentials and session tokens outside the ledger.

## References

- [Vigil workflows and run history](https://github.com/Vigil-SOC/vigil)
- [Dify workflow platform](https://github.com/langgenius/dify)
- [Clawdstrike policy guards](https://github.com/backbay-labs/clawdstrike)
