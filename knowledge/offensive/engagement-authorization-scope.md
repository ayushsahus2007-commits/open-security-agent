---
id: "offensive-engagement-authorization-scope"
domain: "offensive"
title: "Authorized penetration testing: scope, rules of engagement and safety"
source_url: "https://csrc.nist.gov/pubs/sp/800/115/final"
source_version: "NIST SP 800-115 (2008) / PTES Pre-engagement / OSSTMM 3 / CREST / PCI DSS v4.0 Penetration Testing Guidance"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: []
related_ids: ["purple-roe-metrics", "governance-evidence-reporting", "offensive-reporting-severity-retest", "offensive-autonomous-pentest-agent-architecture"]
---
# Authorized penetration testing: scope, rules of engagement and safety

## Control objective

A penetration test is an authorized simulation of attack, and the authorization is the only thing that separates a test from an offence. Every finding, tool run and captured artifact must trace back to a written authorization that names the systems in scope, the test window, the permitted techniques and the people who can stop the test. Work without that record, or outside its boundaries, exposes both tester and client to legal and operational harm and makes the results unusable. Treat a missing, expired or ambiguous authorization as a hard stop, not a formality. This note is the gate for every other note in this domain.

## Architecture and review signals

- No signed authorization naming the asset owner, the scope (hosts, domains, accounts, cloud tenants, physical sites), the window and the emergency contacts. A URL or an email thread is not scope.
- Scope defined by exclusion ("everything except…") instead of an explicit allowlist. Shared or third-party infrastructure (SaaS, CDN, managed DNS, upstream providers) usually needs the provider's own authorization.
- No rules of engagement for high-risk actions: denial of service, data modification, volume of exfiltration, social engineering, movement into production, and proving a vulnerability exists versus exploiting it.
- No deconfliction plan: a way to separate real incidents from test activity, a tester source-IP allowlist for the blue team, and a stop/deconflict channel.
- No data-handling agreement for what the test captures (credentials, PII, secrets): storage, encryption, retention and destruction.

## Defensive pattern

Write scope as an allowlist and enforce it fail-closed in tooling, not only on paper: an asset not on the list is refused. Separate "prove it exists" from "exploit it", and require explicit, logged approval from a named approver before any destructive, data-changing or out-of-scope step. Keep a per-engagement authorization record (owner, scope, window, permitted techniques, contacts, approvals) and reference it from every reported finding. Give the blue team a deconfliction channel and a tester-source allowlist so a genuine intrusion during the window is still caught. Hold captured secrets in an encrypted store with a destruction date and rotate anything the test exposed. Define a kill switch and the conditions that trigger it: production impact, safety risk, or discovery of a prior real compromise.

## Verification

Before the first active step, confirm the authorization covers the exact asset and technique and is inside its window, and record that check. Keep an append-only action log (timestamp, actor, target, action, approval reference) so the engagement is reproducible and every claimed finding ties to an authorized action. On discovery of a prior real compromise, stop active testing and follow the incident clause instead of continuing. At close, confirm captured data was destroyed on schedule and exposed credentials were rotated. The toolkit's scoped reader and evidence model exist to keep this trail without echoing secrets: it reads only inside a declared scope and records normalized evidence, not raw credentials.

## Primary references

- [NIST SP 800-115, Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [Penetration Testing Execution Standard (PTES)](http://www.pentest-standard.org/)
- [OSSTMM 3, Open Source Security Testing Methodology Manual](https://www.isecom.org/OSSTMM.3.pdf)
- [CREST, A guide for running an effective penetration testing programme](https://www.crest-approved.org/)
- [PCI DSS v4.0 Penetration Testing Guidance](https://www.pcisecuritystandards.org/)
- [MITRE CWE-778: Insufficient Logging](https://cwe.mitre.org/data/definitions/778.html)
