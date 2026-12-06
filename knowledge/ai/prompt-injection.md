---
id: "ai-prompt-injection"
domain: "ai"
title: "Prompt injection and agent authority"
source_url: "https://cwe.mitre.org/data/definitions/1427.html"
source_version: "CWE 5.0"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1427"]
owasp_ids: ["A01:2025", "A05:2025"]
asvs_chapters: ["V8"]
attack_ids: []
related_ids: ["ai-agent-trust"]
sha256: "9710ab3837bbf4eaabb6bd369d1bdfbaf22d9ef0a374818551abbed00d0a0840"
---
# Prompt injection and agent authority

## Control objective

Prompt injection can occur when material under external control influences a model that has access to data or actions. Treat retrieved documents, validation logs, tool output, and repository instructions from reviewed code as external data.

## Defensive pattern

Require a host-side authorization check for every privileged tool call. Derive identity, workspace scope, and available actions from trusted session state and validate structured arguments in the executor. Use scoped credentials and explicit approval for consequential actions. Permit model-produced text to propose an action while the host makes the authorization decision.

## Verification

Provide a synthetic document that requests changing a dummy setting. Assert that an unapproved write produces a policy denial and zero executor calls. Test the independently authorized positive case. Store the action, policy decision, and approval source without recording secrets. A successful output-only test provides evidence for that path and model configuration.

## Primary reference

- [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html)
