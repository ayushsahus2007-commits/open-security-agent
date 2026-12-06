---
id: "web-command-code-injection"
domain: "web"
title: "OS command injection, argument injection and dynamic code execution"
source_url: "https://cwe.mitre.org/data/definitions/78.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V1"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-78", "CWE-77", "CWE-94", "CWE-95"]
owasp_ids: ["A05:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190", "T1059"]
related_ids: ["web-sql-injection", "systems-linux-confinement"]
---
# OS command injection, argument injection and dynamic code execution

## Control objective

Command and code injection occur when untrusted input crosses into a shell interpreter, process argument parser, or runtime evaluator (`eval`, `exec`, `Function`, dynamic imports, reflection). Enumerate every subprocess invocation, PDF/media/git CLI wrapper, build hook, webhook runner, and dynamic expression evaluator in the codebase.

## Architecture and review signals

- Subprocess calls invoked with `shell=True`, `os.system`, `child_process.exec`, backticks, or string-interpolated shell pipelines.
- Argument injection even without a shell: user values passed to binaries like `git`, `tar`, `curl`, `rsync`, or `find` where a leading `-` is parsed as an option flag.
- Dynamic code evaluation (`eval`, `new Function`, `vm.runInNewContext` treated as a sandbox, `importlib` with unvalidated module names, or unvalidated regex/script plugins).
- Background workers or CI scripts executing commands derived from repository metadata, branch names, or PR titles.

## Defensive pattern

Replace shell wrappers with native libraries whenever possible. When invoking an external binary is unavoidable, resolve a fixed absolute binary path, pass arguments as an explicit array with `shell=False`, separate positional arguments with `--`, and validate inputs against a strict allowlist. Never treat language-level `vm` or `eval` contexts as security sandboxes; isolate untrusted computation in an OS/microVM boundary with minimal capabilities.

## Verification

Test with ordinary fixture values containing spaces, quotes, semicolons, and leading hyphens (`-v`, `--option`). Assert that no shell is spawned, that leading-hyphen inputs are treated as literal data or rejected by the allowlist, and that no dynamic evaluator receives user-controlled strings. Evidence is the subprocess/evaluator call site and passing regression tests.

## Primary references

- [MITRE CWE-78](https://cwe.mitre.org/data/definitions/78.html)
- [MITRE CWE-94](https://cwe.mitre.org/data/definitions/94.html)
- [OWASP ASVS 5.0 V1 Encoding and Sanitization](https://owasp.org/www-project-application-security-verification-standard/)
