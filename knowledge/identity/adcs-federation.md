---
id: "identity-adcs-federation"
title: "AD CS, federation, MFA and certificate governance"
domain: "identity"
subdomain: "adcs-federation"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["identity-ad-privilege-graph"]
cwe_ids: ["CWE-295", "CWE-732"]
attack_ids: []
language: "en"
sha256: "31951cd9fa870d433b2625cdad13de20934b34ebcd007f511b46ecd04cdab25c"
---
# AD CS, federation, MFA and certificate governance

## Technical overview and architecture

CA validates registration, issues certificate and maintains a state of revocation. The federation transforms claims and propagates trust between issuers. MFA protects the authentication step.

## Prerequisites

Catalogue CAs, templates, EKUs, emission ACL, federated identity, recovery, MFA and revocation cycle.

## Invariants and trust boundaries

Use of certificate for identity requires unambiguous association, minimum emission scope and validation of EKU and status. Change of MFA and recovery require strong identity.

## Failure classes, evidence, and false positives

Wide template, mismapped clay or unavailable revocation increase confidence. Planned renewal and machine enrollment may seem suspicious emission.

## Authorized assessment and evidence interpretation

Compare version of the template, expected subject, approval and user you requested in synthetic records. Exercise rotation and revocation with certificates of a test CA.

## Mitigation, contextual impact, and retesting

Separate template administration, AC and applications. Restrict enrollment, apply phishing resistant MFA where fit and retest the recovery flow. Evaluate the impact by the asset, effective authority and the observable condition described in the analysis.

## Limitations and open questions

Repeal depends on caching and consumer behavior. An earlier strong authentication does not guarantee correct ranking of the main federated.

## Primary references

- [Primary reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview)

## Related article

- [Active Directory, Kerberos and effective privilege graphs](ad-privilege-graph.md)
