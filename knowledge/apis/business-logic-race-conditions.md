---
id: "apis-business-logic-race-conditions"
domain: "apis"
title: "Business logic invariants, state machines and race conditions (TOCTOU)"
source_url: "https://cwe.mitre.org/data/definitions/840.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V2"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-840", "CWE-362", "CWE-367", "CWE-841"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V2", "V15"]
attack_ids: []
related_ids: ["foundations-concurrency", "architecture-tenant-jobs"]
---
# Business logic invariants, state machines and race conditions (TOCTOU)

## Control objective

Automated scanners rarely detect business-logic flaws because the code is syntactically valid while violating domain invariants. Audit every money movement, quota/credit deduction, coupon/voucher redemption, multi-step onboarding/checkout workflow, approval transition, and seat/entitlement check for state-machine skipping, numeric edge cases, and concurrent Time-of-Check to Time-of-Use (TOCTOU) races.

## Architecture and review signals

- Read-modify-write sequences (`balance = get_balance(); if balance >= amount: set_balance(balance - amount)`) executed without database row locks (`SELECT ... FOR UPDATE`), atomic conditional updates (`WHERE balance >= amount`), or serializable transactions.
- Multi-step workflows that trust client-submitted step indices, totals, prices, or discount flags instead of re-deriving state on the server.
- Missing idempotency keys on payment, refund, or credit-grant endpoints, or coupon/invite single-use checks lacking a unique database constraint.
- Numeric bugs: negative quantities/transfers, zero-price rounding via IEEE-754 floats instead of integer minor units/Decimal, or integer overflow/underflow.

## Defensive pattern

Model critical workflows as explicit server-side state machines with allowed transition tables enforced inside the database transaction. Use atomic conditional `UPDATE` statements or `SELECT ... FOR UPDATE` with unique idempotency keys for single-use redemptions and ledger mutations. Represent currency in exact integer minor units or fixed-precision decimals, and reject non-positive quantities and out-of-range values at the domain boundary.

## Verification

Write concurrency regression tests issuing two simultaneous fixture requests against a single-use voucher or exact-balance ledger account and assert that exactly one succeeds and the final balance never goes negative. Add state-machine tests attempting to jump directly to a terminal state (e.g., `shipped` or `approved`) without passing required prior states, plus negative/zero amount fixtures.

## Primary references

- [MITRE CWE-840](https://cwe.mitre.org/data/definitions/840.html)
- [MITRE CWE-362](https://cwe.mitre.org/data/definitions/362.html)
- [OWASP ASVS 5.0 V2 Validation and Business Logic](https://owasp.org/www-project-application-security-verification-standard/)
