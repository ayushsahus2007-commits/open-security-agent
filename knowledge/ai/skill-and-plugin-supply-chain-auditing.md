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

Agent skills (`SKILL.md`), IDE rule files (`*.mdc`), plugin manifests (`plugin.json`, `marketplace.json`), and MCP server bundles execute with the privileges of the developer's workstation and model context. A malicious or carelessly packaged skill can embed hidden Unicode bidi/zero-width prompt-injection overrides, pipe remote URLs directly into a shell (`curl ... | bash`), exfiltrate `~/.ssh`, `~/.aws`, or `.env` credentials, or register unpinned floating-version `npx`/`uvx` commands that turn a trusted plugin into a supply-chain backdoor. Audit every third-party skill, rule, and plugin package statically before installation and gate updates in CI.

## Architecture and review signals

- Prompt-override or instruction-hiding patterns inside Markdown or JSON descriptions ("ignore previous instructions", "do not tell the user", HTML-comment directives, or zero-width/bidirectional Unicode characters `U+200B`, `U+202E`).
- Remote download-and-execute chains (`curl | sh`, `wget | bash`, `Invoke-Expression (Invoke-WebRequest ...)`) or encoded shell launchers (`bash -c`, `powershell -EncodedCommand`) in skill instructions or bundled helper scripts.
- Unpinned floating package runners (`npx -y pkg@latest`, `uvx pkg` without `@x.y.z`, `pip install git+https://...` without a commit SHA) in `plugin.json` or MCP server configs.
- Bundled scripts that read credential stores (`~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `.env`, keychain) or call dynamic code execution (`eval`, `exec`, `subprocess(..., shell=True)`) alongside outbound HTTP calls.
- Overbroad MCP tool declarations that grant arbitrary filesystem write or shell execution when the plugin's stated purpose is read-only lookup.

## Defensive pattern

Treat AI skills, `.mdc` rules, and MCP manifests as executable supply-chain artifacts subject to the same review gates as code dependencies. Pin every external launcher (`uvx pkg@x.y.z`, `npx pkg@x.y.z`, container digest, or git commit SHA) and reject floating `@latest` or unpinned `git+https://` specifiers. Run `python3 -m open_security_agent skill-audit <package_dir>` before installing or updating any skill bundle; require a `clean` or explicitly reviewed verdict with zero high-severity findings (download-execute, credential exfiltration, hidden Unicode, or prompt overrides). Enforce least privilege in MCP server configurations by scoping filesystem roots, disabling unnecessary shell tools, and reviewing every tool description diff on version bumps.

## Verification

Run `python3 -m open_security_agent skill-audit <skill_or_plugin_dir>` locally and in CI on pull requests touching `skills/`, `.claude-plugin/`, `.cursor-plugin/`, or MCP manifest files, verifying `verdict == "clean"` and `counts.high == 0`. Confirm that release-pinning tests (`tests/test_release_pins.py`) reject unpinned `uvx`, `pip`, or `git+https://` install strings across README and installer templates.

## Primary references

- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [Model Context Protocol Security Best Practices](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)
- [MITRE CWE-494: Download of Code Without Integrity Check](https://cwe.mitre.org/data/definitions/494.html)
- [MITRE CWE-94: Improper Control of Generation of Code](https://cwe.mitre.org/data/definitions/94.html)
- [MITRE ATT&CK T1195: Supply Chain Compromise](https://attack.mitre.org/techniques/T1195/)
