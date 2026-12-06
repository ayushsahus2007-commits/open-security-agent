---
id: "identity-effective-privilege-evidence"
domain: "identity"
title: "Effective identity privileges and endpoint evidence"
source_url: "https://github.com/SpecterOps/BloodHound"
language: "en"
cwe_ids: []
owasp_ids: ["A01:2025"]
asvs_chapters: []
attack_ids: []
review_status: "editorial"
sha256: "800d7a250158c392d9e087f833f829cd4f293f127463b450fbdef6223a048ccc"
---
# Effective identity privileges and endpoint evidence

## Control objective

Review effective identity privileges using owner-supplied evidence. Separate explicit grants, nested membership, inherited policy, and time-limited permission. Annotate each edge with the source, collection scope, timestamp, and precondition. A graph edge represents a declared relationship within an evidence snapshot.

## Verification

Compare one permitted service identity with an unrelated synthetic identity. Reopen the authoritative policy or directory record for each significant edge. Confirm whether a grant expires or changes across deployment profiles. On endpoints, correlate identity, trusted binary provenance, parent process, and policy decision rather than treating a binary name or signer as proof of intent.

## Review boundaries

Use inventory gaps to drive further evidence collection through the owner. Separate business-approved administration from unsupported or excessive privileges. Leave runtime confirmation pending when observations are unavailable.

## References

- [Primary source](https://github.com/SpecterOps/BloodHound)
- [LOLBAS Windows reference](https://github.com/LOLBAS-Project/LOLBAS)
- [GTFOBins Unix reference](https://github.com/GTFOBins/GTFOBins.github.io)
