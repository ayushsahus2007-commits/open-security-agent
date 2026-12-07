---
id: "offensive-reference-corpora"
domain: "offensive"
title: "Using public offensive-security reference corpora responsibly"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG 4.2 / community reference corpora (2026)"
retrieved_at: "2026-12-07"
content_type: "reference"
language: "en"
review_status: "editorial"
cwe_ids: []
owasp_ids: ["A05:2025"]
asvs_chapters: []
attack_ids: []
related_ids: ["offensive-web-application-assessment", "offensive-engagement-authorization-scope", "offensive-source-to-sink-taint-slicing", "offensive-access-control-route-auditing"]
---
# Using public offensive-security reference corpora responsibly

## Control objective

Large community corpora catalogue vulnerability classes, test techniques and tooling. They are the fastest way to recall the full set of things a given surface can get wrong, so an authorized reviewer uses them as a checklist of *what to look for*, not as a script to run against a target. The value is coverage: when reviewing a login flow, the corpus reminds you of the dozen auth and session weaknesses to check. The risk is treating a payload list as a plan. This note names the corpora the agents may consult and the rules for turning them into review, not attack.

## Architecture and review signals

- [OWASP Web Security Testing Guide (WSTG)](https://owasp.org/www-project-web-security-testing-guide/) — the canonical, categorised testing methodology. Start here; it maps to the toolkit's own checklists.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — one folder per vulnerability class (injection, SSRF, SSTI, deserialization, JWT, OAuth, request smuggling, prototype pollution, and more), each with detection notes and mitigations. Use the class list as a coverage map against the knowledge base.
- [HackTricks](https://github.com/HackTricks-wiki/hacktricks) — technique-by-technique notes across web, cloud, Active Directory, Linux and Windows privilege escalation. Deep but fast-moving; confirm against a primary source before acting.
- [The-Art-of-Hacking / h4cker](https://github.com/The-Art-of-Hacking/h4cker) — references by domain, AI-security material and lab-building guides, useful for scoping a learning path or a lab.
- [the-book-of-secret-knowledge](https://github.com/trimstray/the-book-of-secret-knowledge) — a broad index of tools, one-liners and manuals; a directory to find a tool, not a source of techniques.

A corpus is a map. The authoritative sources stay OWASP, MITRE CWE and ATT&CK, NIST, and the vendor's own documentation, which the knowledge notes cite.

## Defensive pattern

For each surface in scope, walk the matching corpus category as a checklist and, for every class it lists, record whether the control is present, absent or not applicable — the same discipline as the WSTG and the toolkit's checklists. Translate each offensive class into its defensive control: a payload family is a reminder to parameterise, validate, bind or deny, not a thing to fire. Pair every class with its detection and mitigation from the matching knowledge note.

## Verification

Work only inside a written authorization and scope (see the engagement note). Confirm each class the corpus raised with the toolkit's static analyzers (`route-audit`, `taint-slice`, `crypto-inventory`, `review-manifests`) and by reading the code at the call site, not by firing payloads from a list. Prove a finding with a minimal, non-destructive request and record the class, the location and the fix. Never paste a raw payload or a credential into a report.

## Primary references

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top 10:2025](https://owasp.org/Top10/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [MITRE CWE](https://cwe.mitre.org/)
