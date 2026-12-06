---
id: "cryptography-pki-rotation"
domain: "cryptography"
title: "PKI certificate lifecycle, revocation, signature and key rotation"
source_url: "https://cabforum.org/working-groups/server/baseline-requirements/documents/"
source_version: "CA/Browser Forum TLS Baseline Requirements (ballot SC-081v3) / RFC 5280 / RFC 6960 / RFC 8555 / RFC 9773 / ASVS 5.0 V11, V12"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-295", "CWE-298", "CWE-299", "CWE-324"]
owasp_ids: ["A04:2025", "A02:2025"]
asvs_chapters: ["V11", "V12"]
attack_ids: ["T1552.004"]
related_ids: ["cryptography-post-quantum-migration", "cryptography-crypto-agility-inventory", "cryptography-tls-configuration-certificate-lifecycle", "networking-tls-quic"]
---
# PKI certificate lifecycle, revocation, signature and key rotation

## Control objective

Certificates fail in two ways: they expire or change before relying systems are ready, which is an outage, or a private key leaks and the certificate stays trusted until it expires. Under CA/Browser Forum ballot SC-081v3 the maximum validity of a subscriber certificate is 200 days from 15 March 2026, 100 days from 15 March 2027 and 47 days from 15 March 2029, so manual renewal stops working. Inventory every certificate and key: issuer, subject names, expiry, key algorithm, private key location, renewal owner, clients that pin it, and the trust stores holding each root and intermediate.

## Architecture and review signals

- Certificates renewed by hand, with no ACME client or other automation and no expiry monitoring.
- Private keys copied between hosts, kept in repositories, images or backups, or reused unchanged across renewals for years.
- Clients that skip revocation or soft-fail (a blocked OCSP or CRL fetch is treated as valid), or that depend on OCSP alone: Let's Encrypt ended its OCSP service on 6 August 2025 and publishes CRLs only.
- Pinned leaf certificates or pinned intermediates in mobile apps, agents and devices, which break on routine reissue.
- A private CA with one long-lived root kept online, no tested procedure to replace an intermediate.
- Signature verification for code, documents or tokens that ignores expiry, revocation or the signing time, and has no timestamp.
- Algorithm names and key or signature sizes fixed in schemas and firmware, which blocks a later move to post-quantum signatures.

## Defensive pattern

Automate issuance and renewal with ACME (RFC 8555). Renew at about two thirds of the lifetime, or follow the CA's ACME Renewal Information (RFC 9773) window, and generate a new key at each renewal. Prefer short lifetimes to revocation checking: a certificate valid for days limits a stolen key without client cooperation.

Rotate without an outage by overlapping trust. To replace a CA, distribute the new anchor to every trust store, confirm clients accept both, issue leaves from the new chain, and remove the old anchor only after the last old certificate has expired. Pin a CA key with a backup pin, never a leaf. Timestamp signatures so they stay verifiable after the signing certificate expires. Record certificates in the cryptographic inventory; automation and short lifetimes are also the route to quantum-safe certificates.

## Verification

Use `openssl x509 -noout -enddate -checkend 2592000` in monitoring to fail when a certificate expires within 30 days. In a test PKI, revoke a certificate and confirm each client type rejects it, then block the CRL and OCSP endpoints and record whether the client fails open or closed. Force an early renewal and confirm the service picks up the new certificate and a new key with no failed requests. Verify a signed artefact after its signing certificate has expired and confirm the timestamp is honoured.

## Primary references

- [CA/Browser Forum, TLS Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/documents/)
- [CA/Browser Forum, Ballot SC-081v3: Schedule of Reducing Validity and Data Reuse Periods](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)
- [RFC 5280, Internet X.509 PKI Certificate and CRL Profile](https://www.rfc-editor.org/rfc/rfc5280.html)
- [RFC 6960, Online Certificate Status Protocol (OCSP)](https://www.rfc-editor.org/rfc/rfc6960.html)
- [RFC 8555, Automatic Certificate Management Environment (ACME)](https://www.rfc-editor.org/rfc/rfc8555.html)
- [RFC 9773, ACME Renewal Information (ARI) Extension](https://www.rfc-editor.org/rfc/rfc9773.html)
- [Let's Encrypt, OCSP Service Has Reached End of Life](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life)
- [NIST SP 1800-16, Securing Web Transactions: TLS Server Certificate Management](https://csrc.nist.gov/pubs/sp/1800/16/final)
- [MITRE CWE-299](https://cwe.mitre.org/data/definitions/299.html)
