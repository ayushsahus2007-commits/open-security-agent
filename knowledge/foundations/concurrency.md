---
id: "foundations-concurrency"
domain: "foundations"
title: "Concurrency, linearizability, and atomicity testing"
source_url: "https://cwe.mitre.org/data/definitions/362.html"
source_version: "CWE-362 and CWE-367 / PostgreSQL current documentation / IETF Idempotency-Key draft"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-362", "CWE-367", "CWE-667", "CWE-833"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V2", "V15"]
attack_ids: []
related_ids: ["apis-business-logic-race-conditions", "foundations-distributed-systems", "apis-webhooks-async-messaging"]
---
# Concurrency, linearizability, and atomicity testing

## Control objective

A check and the action that depends on it are two steps. If another request, thread or process can run between them, the check proves nothing. The cost is a balance, coupon or single-use token spent twice, a limit bypassed, a permission test applied to a file that has since been swapped, or a deadlock that takes the service down. Inventory every read-then-write on shared state: balances, quotas, stock, one-time tokens, uniqueness tests and file paths that are checked and then opened.

## Architecture and review signals

- `SELECT` followed by `UPDATE` in application code with no `SELECT ... FOR UPDATE`, version column or guarded write such as `UPDATE accounts SET balance = balance - :n WHERE id = :id AND balance >= :n`.
- "Already used" or uniqueness enforced by a query instead of a `UNIQUE` constraint.
- Reliance on default isolation: PostgreSQL defaults to Read Committed, which allows lost updates in read-modify-write code. `SERIALIZABLE` used without a retry on SQLSTATE `40001`.
- Filesystem TOCTOU: `access()` or `stat()` followed by `open()` on a path inside a directory another user can write; temporary files with predictable names; no `O_EXCL` or `O_NOFOLLOW`.
- Handlers with side effects (payment, transfer, message send) that clients retry, with no `Idempotency-Key` handling, or with the key recorded after the side effect.
- Locks taken in different orders on different code paths, a lock held across a network call, or an in-process mutex guarding state that several replicas share.
- Shared maps and caches mutated without synchronisation; lazy initialisation with double-checked locking.

## Defensive pattern

Put the invariant in the datastore: a constraint, a guarded write, compare-and-set on a version, or a serializable transaction with a bounded retry. Redeem one-time tokens with a single statement (`UPDATE ... SET used = true WHERE id = :id AND used = false`) and require exactly one affected row. Store the idempotency key and a request fingerprint in the same transaction as the effect, under a unique index, and return the stored response on a repeat.

For files, open once and operate on the descriptor: `fstat` after `open`, `openat2` with `RESOLVE_BENEATH` or `RESOLVE_NO_SYMLINKS`, and `mkstemp` or `O_TMPFILE` for temporary files. Document one global lock order. Across replicas, use database locks or leases with fencing tokens, not process-local mutexes.

## Verification

In a test environment, release 50 identical requests at once from behind a barrier against a single coupon, token or balance. Assert exactly one success and that the ledger sum still equals the balance. Repeat with one `Idempotency-Key` and assert one effect and identical responses. Run Go tests with `go test -race` and C or C++ tests built with `-fsanitize=thread`; expect no reports. For file handling, have a second test user replace the checked path with a symlink between check and use, and expect the operation to be refused.

## Primary references

- [CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization](https://cwe.mitre.org/data/definitions/362.html)
- [CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [PostgreSQL: Transaction Isolation](https://www.postgresql.org/docs/current/transaction-iso.html)
- [IETF draft: The Idempotency-Key HTTP Header Field](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/)
- [openat2(2) Linux manual page](https://man7.org/linux/man-pages/man2/openat2.2.html)
- [Go Data Race Detector](https://go.dev/doc/articles/race_detector)
- [Clang ThreadSanitizer](https://clang.llvm.org/docs/ThreadSanitizer.html)
