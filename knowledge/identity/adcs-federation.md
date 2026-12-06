---
id: "identity-adcs-federation"
domain: "identity"
title: "AD CS, federation, MFA and certificate governance"
source_url: "https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf"
source_version: "SpecterOps Certified Pre-Owned (ESC1 to ESC8) / Microsoft KB5014754 and KB5005413 / MITRE ATT&CK T1649, T1606.002"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-295", "CWE-732", "CWE-269"]
owasp_ids: ["A02:2025", "A07:2025"]
asvs_chapters: []
attack_ids: ["T1649", "T1606.002", "T1484.002"]
related_ids: ["identity-ad-privilege-graph", "identity-authn-mfa-recovery", "cryptography-pki-rotation", "identity-effective-privilege-evidence"]
---
# AD CS, federation, MFA and certificate governance

## Control objective

Active Directory Certificate Services (AD CS) and a federation service both mint credentials that other systems accept without asking for a password or MFA. A certificate template that lets a user name another identity, or a stolen token-signing key, gives an attacker any account, and the access survives password resets. Inventory every enterprise CA, published template, enrollment interface, explicit certificate mapping, federation trust and token-signing certificate.

## Architecture and review signals

- ESC1: a template with an authentication EKU where the requester supplies the subject (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`), low-privileged groups can enroll, and no manager approval is required.
- ESC2 and ESC3: a template with the Any Purpose EKU or no EKU, or with the Certificate Request Agent EKU that lets the holder enroll on behalf of other users, enrollable by low-privileged users.
- ESC4 and ESC5: write access for non-administrators to a template object or to other PKI objects such as the CA computer account or `NTAuthCertificates`.
- ESC6 and ESC7: the CA flag `EDITF_ATTRIBUTESUBJECTALTNAME2`, which accepts a requester-supplied subject alternative name on any template, or `ManageCA` or `ManageCertificates` rights on the CA held by non-administrators.
- ESC8: HTTP enrollment endpoints (Web Enrollment, Certificate Enrollment Web Service) that accept NTLM without Extended Protection, open to relay.
- Certificate mapping: weak `altSecurityIdentities` formats (`X509IssuerSubject`, `X509SubjectOnly`, `X509RFC822`) and domain controllers not enforcing strong mapping under KB5014754.
- Federation: a token-signing private key that can be exported from the AD FS configuration allows forged SAML assertions for any user, with MFA claims included (Golden SAML, T1606.002). An attacker with tenant admin rights can also add or alter a federated domain (T1484.002).

## Defensive pattern

On templates, clear "Supply in the request" unless manager approval is on, restrict enrollment to named groups, and remove Any Purpose and unused agent templates. Clear `EDITF_ATTRIBUTESUBJECTALTNAME2`. Limit CA and template ACLs to PKI administrators. Disable HTTP enrollment or require HTTPS with Extended Protection for Authentication and no NTLM, per KB5005413. Keep domain controllers in full enforcement of strong mapping, so a certificate needs the SID extension (OID 1.3.6.1.4.1.311.25.2) or a strong explicit mapping such as `X509IssuerSerialNumber`. Treat CAs and AD FS servers as Tier 0, keep their keys in an HSM, and after any suspected compromise follow Microsoft's emergency rotation procedure for the AD FS certificates. Prefer cloud authentication with phishing-resistant MFA to federation.

## Verification

In an owned environment, run `certutil -getreg policy\EditFlags` on each CA and confirm the SAN flag is absent. Dump templates with `certutil -v -dstemplate` and check name flags, EKUs and enrollment permissions. Review the Microsoft Defender for Identity certificate posture assessments. From a test user, request a certificate with another user's UPN in the SAN and expect denial. Check `StrongCertificateBindingEnforcement` and KDC events 39, 40 and 41 for weak mappings. Alert on requests where requester and subject differ and on changes to templates, federation settings and token-signing certificates.

## Primary references

- [SpecterOps, Certified Pre-Owned: Abusing Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [Microsoft KB5014754, Certificate-based authentication changes on Windows domain controllers](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)
- [Microsoft KB5005413, Mitigating NTLM relay attacks on AD CS](https://support.microsoft.com/en-us/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429)
- [Microsoft Defender for Identity, Certificates security posture assessments](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates)
- [Microsoft, Emergency rotation of the AD FS certificates](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-emergency-ad-fs-certificate-rotation)
- [CISA AA21-008A, Detecting Post-Compromise Threat Activity in Microsoft Cloud Environments](https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-008a)
- [MITRE ATT&CK T1649, Steal or Forge Authentication Certificates](https://attack.mitre.org/techniques/T1649/)
- [MITRE ATT&CK T1606.002, Forge Web Credentials: SAML Tokens](https://attack.mitre.org/techniques/T1606/002/)
