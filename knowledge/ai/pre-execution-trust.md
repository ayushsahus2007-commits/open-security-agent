---
id: "ai-pre-execution-trust"
domain: "ai"
title: "Agent pre-execution authorization and plugin trust"
source_url: "https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html"
language: "en"
cwe_ids: ["CWE-862", "CWE-494"]
owasp_ids: ["A01:2025", "A08:2025"]
asvs_chapters: ["V8", "V15"]
attack_ids: []
review_status: "editorial"
sha256: "452e9821d97eb6167a81430c2fe9ca9339c935979c30aec9786262e0e10e169d"
---
# Agent pre-execution authorization and plugin trust

## Control objective

Separate an agent's proposed action from the host's permission decision. Establish tool identity, trusted policy, workspace, and execution context outside free-form model output. Installing a plugin changes the trust boundary. Inspect its action permissions, dependencies, and executable hooks before enabling it. Pin the trusted revision and avoid inheriting production credentials.

## Verification

Use inert requests and a synthetic host adapter to exercise positive decisions, rejected writes, unknown tool identities, and invalid policy inputs. Assert that a rejected request produces zero calls to the fake executor. Review whether decisions survive adapter changes and mode transitions. Log enough to explain decisions while keeping credential bytes, prompts, and private file data out of the audit trail.

## Limits

A hook checks events that reach that hook. Process isolation, least-privilege credentials, scoped file access, and network restrictions require separate host controls. Assess installation and update paths independently, including recovery when a policy or plugin becomes unavailable.

## References

- [Primary guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- [AgentGuard](https://github.com/AxoraSecurity/agentguard)
- [CC Safety Net security model](https://github.com/kenryu42/cc-safety-net/blob/267e8d083eccd0512da3652c6b632bb20b33d2fd/SECURITY.md)
- [Trail of Bits agentic Actions auditor](https://github.com/trailofbits/skills/tree/149d7b21f4067765b82e67029730b42d228ef4b4/plugins/agentic-actions-auditor)
