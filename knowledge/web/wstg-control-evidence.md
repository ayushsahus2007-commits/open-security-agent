---
id: "web-wstg-control-evidence"
domain: "web"
title: "OWASP WSTG control coverage and evidence"
source_url: "https://wstg.owasp.org/v4.2/"
language: "en"
cwe_ids: []
owasp_ids: []
asvs_chapters: []
attack_ids: []
review_status: "editorial"
sha256: "9ede5540a85d031c7d71b54376790f47f45d94a34de14afb5558a2d198a714aa"
---
# OWASP WSTG control coverage and evidence

## Control objective

Map review questions to a versioned OWASP WSTG scenario and a concrete control on the named revision. Attach the protected operation, authenticated principal, policy expectation, and observable effect. Include API and browser paths separately when their request handling or enforcement differs.

## Verification

Record a positive case, a denied case, and the evidence for each using synthetic accounts or provided artifacts. Track skipped scenarios with the reason and accountable owner. A scanner observation supplies a lead, while the evidence of a control decision comes from the relevant configuration, source, regression test, or supplied observation. When a tool emits SARIF, preserve the export digest and result pointer before independent review.

## Review boundaries

Treat generic input-risk taxonomies as coverage prompts. Match them to project-specific parser and authorization boundaries. A completed WSTG mapping describes the scenarios and revision reviewed.

## References

- [Primary source](https://wstg.owasp.org/v4.2/)
- [OWASP WSTG repository](https://github.com/OWASP/wstg)
- [OWASP ASVS](https://asvs.owasp.org/)
