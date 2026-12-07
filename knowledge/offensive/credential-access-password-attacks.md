---
id: "offensive-credential-access-password-attacks"
domain: "offensive"
title: "Credential access: password attacks, dumping and relay"
source_url: "https://attack.mitre.org/tactics/TA0006/"
source_version: "MITRE ATT&CK v20.1 (October 2026) / NIST SP 800-63B-4 / OWASP WSTG 4.2"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-307", "CWE-521", "CWE-916", "CWE-522"]
owasp_ids: ["A07:2025"]
asvs_chapters: ["V6", "V7"]
attack_ids: ["T1110", "T1110.001", "T1110.003", "T1110.004", "T1003", "T1552", "T1552.001", "T1555", "T1557", "T1557.001", "T1040", "T1056.001", "T1621"]
related_ids: ["offensive-active-enumeration-service-discovery", "identity-passkeys-webauthn-sessions", "offensive-active-directory-attack-paths", "offensive-lateral-movement-pivoting", "detection-soc-telemetry-evidence"]
---
# Credential access: password attacks, dumping and relay

## Control objective

Credentials are the most reliable way into and across an environment, so credential access (ATT&CK TA0006) is tested early and defended hard. The classes are: online guessing against a login (password spraying, credential stuffing and brute force, T1110 and its sub-techniques); offline recovery of hashes captured from memory, databases or files (T1003, T1552, T1555); interception and relay on the network (adversary-in-the-middle and SMB relay, T1557, T1557.001, T1040); and defeating a second factor by fatigue or interception (T1621). A test measures how far a single valid credential travels; a mature environment makes the answer "not far".

## Architecture and review signals

- Authentication endpoints without rate limiting, lockout or anomaly detection, so spraying a common password across many accounts (T1110.003) or replaying breached pairs (T1110.004) goes unnoticed (CWE-307).
- Password-equivalent secrets at rest: hashes stored with fast or unsalted algorithms (CWE-916), credentials in config files, scripts, environment variables and CI logs (T1552.001), and browser or OS credential-store material (T1555).
- Legacy and fallback authentication that bypasses MFA: basic auth, legacy mail and directory protocols, app passwords and SSO fallbacks.
- Network conditions for relay: LLMNR/NBT-NS and mDNS enabled, SMB signing not required, and NTLM still accepted where Kerberos or modern auth would serve (T1557.001).
- MFA that is phishable or push-only, inviting fatigue and request-generation attacks (T1621).

## Defensive pattern

Move to phishing-resistant, hardware-backed authentication (WebAuthn/passkeys) and disable legacy and fallback paths; where passwords remain, store them with a memory-hard algorithm (Argon2id or scrypt) with a per-secret salt and screen against breach corpora per NIST SP 800-63B-4. Enforce rate limiting, intelligent lockout and impossible-travel detection on every authentication surface. Keep secrets in a managed store, never in files or environment variables, and rotate on exposure. Disable LLMNR/NBT-NS and mDNS, require SMB and LDAP signing, and remove NTLM where possible. Require number-matching MFA and alert on push fatigue. See the passkeys-and-sessions note for the authentication-side controls.

## Verification

With authorization, run a low-and-slow spray within the agreed rate and confirm lockout and alerting fire; record that the control worked, not the password. Confirm reset and SSO-fallback flows cannot skip MFA. Search repositories, images and CI logs for credential patterns and report the location, not the secret. On the network, confirm signing is required and legacy name resolution is disabled so relay is refused. Tie each finding to the authentication control it breaks and re-test after remediation. The toolkit's secret-scan normalization records credential-exposure evidence by location and never echoes the matched secret.

## Primary references

- [MITRE ATT&CK, Credential Access (TA0006)](https://attack.mitre.org/tactics/TA0006/)
- [MITRE ATT&CK T1110, Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK T1557, Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/)
- [NIST SP 800-63B-4, Digital Identity Guidelines: Authentication](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [MITRE CWE-916: Use of Password Hash With Insufficient Computational Effort](https://cwe.mitre.org/data/definitions/916.html)
