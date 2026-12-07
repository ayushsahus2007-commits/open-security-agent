---
id: "ai-skill-and-plugin-supply-chain-auditing"
domain: "ai"
title: "Pre-install security auditing of AI skills, agent plugins and MCP servers"
source_url: "https://genai.owasp.org/llm-top-10/"
source_version: "OWASP Top 10 for LLM Applications (2025) / OWASP Agentic AI Threats / MCP Security"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-94", "CWE-78", "CWE-494", "CWE-829", "CWE-200"]
owasp_ids: ["A03:2025", "A05:2025", "A08:2025"]
asvs_chapters: ["V13", "V15"]
attack_ids: ["T1059", "T1195"]
related_ids: ["ai-mcp-tool-poisoning-server-trust", "ai-pre-execution-trust", "ai-prompt-injection", "ai-mcp-agents"]
---
# Pre-install security auditing of AI skills, agent plugins and MCP servers

## Control objective

Agent skills (`SKILL.md`), reference Markdown notes, `AGENTS.md` / `CLAUDE.md` briefs, IDE rule files (`*.mdc`), plugin manifests (`plugin.json`, `marketplace.json`), and MCP server bundles execute with the privileges of the developer's workstation and model context. A malicious or carelessly packaged skill can embed hidden Unicode bidi/zero-width/tag prompt-injection overrides, pipe or stage remote downloads into a shell or PowerShell interpreter, harvest local SSH/cloud credentials or environment variables, or register unpinned floating-version package runners that turn a trusted plugin into a supply-chain backdoor. Audit every file in a third-party skill, rule, and plugin package statically before installation and gate updates in CI.

## Architecture and review signals

- Prompt-override, stealth-hiding, HTML-comment directives, or invisible Unicode control characters (zero-width, bidirectional Trojan Source overrides, or Unicode Tag-block smuggling characters) anywhere in `SKILL.md`, `references/`, `AGENTS.md`, or manifest descriptions.
- Remote download-and-execute chains (piped shell downloads, PowerShell web-request expression cradles, shell process substitution, two-step download-then-execute scripts, or encoded command launchers) in skill instructions or bundled helper scripts.
- Unpinned floating package runners (remote `npx` or `uvx` invocations without an exact semantic version or commit SHA, or branch-head `git+https` specifiers) in plugin or MCP server configs.
- Bundled scripts that read host credential stores (SSH private keys, cloud credential files, system shadow files, or environment secrets sent over HTTP) or invoke dynamic code evaluation alongside outbound network calls, or unexpected compiled binaries bundled inside a skill folder.
- Overbroad MCP tool declarations that grant arbitrary filesystem write or shell execution when the plugin's stated purpose is read-only lookup.

## Defensive pattern

Treat AI skills, `references/`, `AGENTS.md`, `.mdc` rules, and MCP manifests as executable supply-chain artifacts subject to the same review gates as code dependencies. Pin every external launcher (`uvx pkg@1.2.3`, `npx -y pkg@1.2.3`, container digest, or 40-char git commit SHA) and reject floating `@latest` or branch-head specifiers. Run `python3 -m open_security_agent skill-audit --scope <package_dir>` before installing or updating any skill bundle; require `risk_tier == "no-heuristic-hits"` (remembering that static heuristics cannot prove safety against novel obfuscation or runtime behavior) and zero `high-risk` findings. Enforce least privilege in MCP server configurations by scoping filesystem roots, disabling unnecessary shell tools, and reviewing every tool description diff on version bumps.

## Verification

Run `python3 -m open_security_agent skill-audit --scope <skill_or_plugin_dir>` locally and in CI on pull requests touching `skills/`, `.claude-plugin/`, `.cursor-plugin/`, or MCP manifest files, verifying `risk_tier == "no-heuristic-hits"` and `finding_count == 0`. Confirm that release-pinning tests (`tests/test_release_pins.py`) reject unpinned `uvx`, `pip`, or `git+https` install strings across README and installer templates.

## Primary references

- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [Model Context Protocol Security Best Practices](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)
- [MITRE CWE-494: Download of Code Without Integrity Check](https://cwe.mitre.org/data/definitions/494.html)
- [MITRE CWE-94: Improper Control of Generation of Code](https://cwe.mitre.org/data/definitions/94.html)
- [MITRE ATT&CK T1195: Supply Chain Compromise](https://attack.mitre.org/techniques/T1195/)
