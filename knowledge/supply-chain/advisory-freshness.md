---
id: "supply-chain-advisory-freshness"
domain: "supply-chain"
title: "Advisory freshness and deployed artifact provenance"
source_url: "https://csrc.nist.gov/pubs/sp/800/218/final"
language: "en"
cwe_ids: ["CWE-1104"]
owasp_ids: ["A03:2025"]
asvs_chapters: ["V15"]
attack_ids: []
review_status: "editorial"
sha256: "2807cfdc8415a9c725c52c8b849a8b111f1347e4ffe93ac288a913bacd0c06f7"
---
# Advisory freshness and deployed artifact provenance

## Review objective

Keep the advisory publication time, source retrieval time, and deployment observation time distinct. Retain the source advisory version or revision. A manifest range, a resolved dependency, and a running binary are different artifacts. Distribution package revisions and vendor backports can change applicability even when an upstream version string matches.

## Verification

Compare the lockfile or SBOM coordinate with the built artifact digest and the deployed release identifier. Ask for the relevant vendor advisory and resolved version evidence. Validate one fabricated match, one non-match, and one unknown deployment record before trusting a bulk workflow. Preserve unsupported package formats and stale advisory snapshots as explicit gaps. Prefer local reports when code or dependency metadata includes private registry or package names.

## Reporting

Separate dependency presence, deployed applicability, and triage priority. Date and identify each checked source and keep the reviewed artifact digest. A post-fix scan should use comparable scanner settings and record the new advisory snapshot date so coverage changes do not look like a code fix.

## References

- [Primary guidance](https://csrc.nist.gov/pubs/sp/800/218/final)
- [PYA dated threat feed](https://github.com/AgriciDaniel/pya/tree/416c17fa09a234a1a34709d31b335d30196b9899/skills/pya/feed)
- [Ghost AppSec skills](https://github.com/ghostsecurity/skills)
