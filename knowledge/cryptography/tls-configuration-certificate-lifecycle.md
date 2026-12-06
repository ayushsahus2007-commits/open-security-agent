---
id: "cryptography-tls-configuration-certificate-lifecycle"
domain: "cryptography"
title: "TLS configuration and certificate lifecycle"
source_url: "https://www.rfc-editor.org/rfc/rfc9325"
source_version: "RFC 9325 (BCP 195) / RFC 9525 / RFC 8555 / CA/Browser Forum TLS Baseline Requirements (SC-063, SC-081v3) / ASVS 5.0 V12"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-295", "CWE-297", "CWE-298", "CWE-299", "CWE-326", "CWE-319"]
owasp_ids: ["A04:2025", "A02:2025"]
asvs_chapters: ["V12", "V11"]
attack_ids: ["T1557", "T1040"]
related_ids: ["networking-tls-quic", "cryptography-pki-rotation", "cryptography-post-quantum-migration", "cryptography-key-management-kms-hsm"]
---
# TLS configuration and certificate lifecycle

## Control objective

TLS fails in two ways: a weak or unverified handshake lets an on-path attacker read or alter traffic, and an expired or unrenewable certificate takes the service down. Inventory every listener (load balancers, ingress controllers, service mesh sidecars, databases, message brokers, SMTP), every outbound client that sets its own trust options, and every certificate with its issuer, expiry and renewal mechanism.

## Architecture and review signals

- Protocol floor below TLS 1.2: `ssl_protocols TLSv1 TLSv1.1`, `MinVersion: tls.VersionTLS10`, or cipher lists with CBC, RC4, 3DES, static RSA key exchange or `aNULL`. RFC 9325 sets TLS 1.2 as the minimum and recommends TLS 1.3.
- Client code that disables verification: `verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `CURLOPT_SSL_VERIFYHOST` set to 0, or a custom `HostnameVerifier` or `X509TrustManager` that accepts everything.
- Hostname checks that read the subject Common Name, or accept a wildcard outside the complete left-most label. RFC 9525 matches `subjectAltName` only.
- mTLS that accepts any certificate chaining to a public or shared CA, with no authorization on the SAN identity, or that trusts a client-certificate header such as `X-Forwarded-Client-Cert` arriving from outside the proxy.
- Missing or short `Strict-Transport-Security`, or a preload request on a domain whose subdomains do not all serve HTTPS.
- Certificates issued by hand, renewal jobs with no alert, OCSP Must-Staple still configured.
- No CAA record and no Certificate Transparency monitoring for owned domains.

## Defensive pattern

Set TLS 1.2 as the floor and prefer TLS 1.3 with ECDHE key exchange and AES-GCM or ChaCha20-Poly1305. Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and add `preload` only after every subdomain serves HTTPS. For mTLS, use a dedicated private CA, require the `clientAuth` extended key usage, map the SAN to an authorization decision, and strip client-certificate headers at the edge.

Automate issuance with ACME (RFC 8555) and let the client follow ACME Renewal Information (RFC 9773) instead of a fixed timer. The CA/Browser Forum Baseline Requirements cap subscriber certificate validity at 200 days from 2026-03-15, 100 days from 2027-03-15 and 47 days from 2029-03-15. Ballot SC-063 made OCSP optional and CRLs mandatory; Let's Encrypt turned off its OCSP responders on 2025-08-06. Remove OCSP Must-Staple and rely on short lifetimes. Publish CAA records (RFC 8659) and subscribe to a Certificate Transparency monitor so unexpected issuance raises an alert.

## Verification

Against an owned endpoint: `openssl s_client -connect host:443 -servername host -tls1_1 </dev/null` must fail, and the same with `-tls1_3` must succeed. `openssl s_client -connect host:443 -servername host -verify_hostname host -verify_return_error </dev/null` must end with `Verify return code: 0 (ok)`. Pipe the certificate into `openssl x509 -noout -dates -issuer -ext subjectAltName` and confirm the lifetime and names. `curl -sI https://host` must show the HSTS header. Add a test fixture with an expired certificate, one with the wrong SAN and one from an untrusted CA, and assert every client refuses all three.

## Primary references

- [RFC 9325, Recommendations for Secure Use of TLS and DTLS](https://www.rfc-editor.org/rfc/rfc9325)
- [RFC 9525, Service Identity in TLS](https://www.rfc-editor.org/rfc/rfc9525)
- [RFC 6797, HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797)
- [HSTS preload list submission requirements](https://hstspreload.org/)
- [RFC 8555, Automatic Certificate Management Environment](https://www.rfc-editor.org/rfc/rfc8555)
- [RFC 9773, ACME Renewal Information Extension](https://www.rfc-editor.org/rfc/rfc9773)
- [CA/Browser Forum TLS Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/)
- [CA/Browser Forum Ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)
- [Let's Encrypt, Ending OCSP Support in 2025](https://letsencrypt.org/2024/12/05/ending-ocsp/)
- [RFC 9162, Certificate Transparency Version 2.0](https://www.rfc-editor.org/rfc/rfc9162)
- [OpenSSL s_client manual](https://docs.openssl.org/3.5/man1/openssl-s_client/)
