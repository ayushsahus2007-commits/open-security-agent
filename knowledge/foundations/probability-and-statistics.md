---
id: "foundations-probability-and-statistics"
domain: "foundations"
title: "Token entropy, birthday bounds, and prevalence, accuracy and uncertainty in detection"
source_url: "https://www.rfc-editor.org/rfc/rfc4086.html"
source_version: "RFC 4086 / NIST SP 800-90A Rev. 1 / OWASP Session Management Cheat Sheet"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-330", "CWE-331", "CWE-338", "CWE-334"]
owasp_ids: ["A04:2025", "A07:2025", "A09:2025"]
asvs_chapters: ["V7", "V11", "V16"]
attack_ids: ["T1110"]
related_ids: ["web-sessions-and-origins", "detection-detection-contract", "research-false-positive-rebuttal", "governance-vulnerability-triage"]
---
# Token entropy, birthday bounds, and prevalence, accuracy and uncertainty in detection

## Control objective

Two numerical mistakes recur in reviews. The first is a secret or identifier with less unpredictability than its length suggests, which leads to guessed tokens and colliding IDs. The second is a detection result read without its base rate: a "99% accurate" alert that is wrong ten times out of eleven, or a clean scan taken as absence of the problem. Inventory every generated secret and identifier (session IDs, reset tokens, API keys, invite codes, one-time codes, IVs, file names) with its generator and bit length, and every detector with its alert volume and labelled outcomes.

## Architecture and review signals

- Weak generators: `Math.random()`, `random.random()`, `rand()`, `java.util.Random`, `mt_rand`, seeds taken from time or PID, or a hash of predictable inputs such as `md5(email + timestamp)`.
- Entropy smaller than it looks: a 6-digit code holds about 20 bits and depends entirely on attempt limits; hex or Base64 encoding adds length, not entropy; tokens truncated, lower-cased or reduced with `byte % 62` (modulo bias).
- Random values that must be unique: by the birthday bound, a collision reaches 50% probability near 1.2 x 2^(n/2) values, about 5 billion for a 64-bit ID.
- No guessing budget: missing rate limits, lockout or expiry on tokens and codes.
- Detection quality quoted from a balanced test set, thresholds tuned on a single week, or "no findings" from a tool whose recall on seeded cases was never measured.
- Small samples reported as certainty: 0 problems in 30 hosts still allows a true rate of about 10% (the rule of three, 3/n, at 95% confidence).

## Defensive pattern

Generate secrets with the operating system CSPRNG (`secrets.token_urlsafe(32)`, `crypto.randomBytes`, `getrandom(2)`, `SecureRandom`) and give bearer tokens at least 128 random bits; the OWASP minimum for session IDs is 64 bits of entropy. Estimate guessing success as attempts x valid tokens / 2^bits over the token lifetime and cap attempts so it stays negligible. Size random unique IDs so the expected count stays far below 2^(n/2), or enforce uniqueness with a constraint.

For detectors, report the confusion matrix at realistic prevalence. Worked example: at 0.1% prevalence, 99% sensitivity and a 1% false positive rate, 100,000 events yield 99 true and 999 false alerts, so precision is about 9%.

## Verification

Collect at least 10,000 tokens from a test instance and check length, alphabet and structure (shared prefixes, embedded timestamps, counters). Statistical tests can expose a bad generator but cannot prove a good one, so also read the code path that produces the token. In the test environment, submit wrong one-time codes repeatedly and confirm lockout or throttling after the documented number of attempts. For each detection rule, compute precision from the last triaged alerts with a Wilson interval, replay seeded true positives, and record recall.

## Primary references

- [RFC 4086: Randomness Requirements for Security](https://www.rfc-editor.org/rfc/rfc4086.html)
- [NIST SP 800-90A Rev. 1: Random Number Generation Using Deterministic Random Bit Generators](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [Python secrets module](https://docs.python.org/3/library/secrets.html)
- [NIST SP 800-61 Rev. 3: Incident Response Recommendations and Considerations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
