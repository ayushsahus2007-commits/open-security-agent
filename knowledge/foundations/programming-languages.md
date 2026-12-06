---
id: "foundations-programming-languages"
domain: "foundations"
title: "Type systems, error handling, and interfaces"
source_url: "https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/"
source_version: "OWASP Top 10:2025 A10 / PHP, ECMAScript, TypeScript and Rust language documentation"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-843", "CWE-704", "CWE-252", "CWE-755", "CWE-636"]
owasp_ids: ["A10:2025"]
asvs_chapters: ["V2", "V15", "V16"]
attack_ids: []
related_ids: ["web-deserialization-prototype-pollution", "apis-mass-assignment-data-exposure", "web-nosql-ldap-orm-injection", "data-pii-logging-error-handling"]
---
# Type systems, error handling, and interfaces

## Control objective

Language semantics decide what happens when a value has the wrong type, a number does not fit, or a call fails. Loose comparison, implicit conversion, ignored errors and over-broad exception handlers become authentication bypasses and controls that fail open. Inventory every comparison of secrets and identifiers, every numeric conversion on sizes, amounts and IDs, every `catch`, `except` or discarded return value around a security decision, and every interface where data changes representation (JSON to typed object, text to bytes, calls into native code).

## Architecture and review signals

- Loose equality: PHP `==`, `in_array` or `array_search` without the strict flag, `switch` on untrusted values; JavaScript `==` and truthiness tests where `"0"`, `[]` and `NaN` behave unexpectedly.
- Type confusion from decoded input: a JSON field expected to be a string that arrives as an array, object, number or boolean (`{"token": true}`, `{"id": {"$ne": null}}`), or a repeated query parameter that becomes an array, with no schema check before use.
- Numeric conversion: narrowing `int64` to `int32` or `size_t` to `int`, floating point for money, JavaScript numbers above 2^53 - 1 used as IDs, parsers that accept `1e3`, `0x10`, a leading `+` or negative quantities.
- Error handling: `except Exception: pass`, an empty `catch`, Go `_ =` on an error, unchecked C return values of `setuid`, `read` or a signature verify; a default branch or `finally` block that grants access; a half-initialised object returned on the error path and then trusted.
- Absent values: an optional user or tenant that, when null or undefined, causes a filter to be skipped instead of the request being refused.
- Text and bytes: length checks in characters where the limit is bytes, Unicode normalisation or case folding applied after validation.

## Defensive pattern

Parse at the boundary: convert untrusted input once into a typed, schema-checked value (JSON Schema, Pydantic strict mode, Zod, serde with `deny_unknown_fields`) and reject on any mismatch. Use strict equality (`===`), and constant-time functions such as `hash_equals` or `hmac.compare_digest` for secrets. Turn on the strictness the toolchain offers: TypeScript `strict` and `noUncheckedIndexedAccess`, PHP `declare(strict_types=1)`, `go vet` and `errcheck`, Rust `#[must_use]` with clippy.

Make every security decision fail closed: the variable starts as deny and becomes allow only on the success path. Catch the narrowest exception type, log it, and return an error instead of continuing.

## Verification

For each endpoint, send negative fixtures: every field as the wrong JSON type, null, missing, duplicated, above the integer maximum, negative and NaN. Expect a 400 response and no state change. Inject faults so the authorization service, the database and the signature check throw or time out, and expect denial, never access. Run linters in CI with no suppressions in security modules: `tsc --strict`, ESLint `eqeqeq`, PHPStan or Psalm at a strict level, `errcheck`.

## Primary references

- [OWASP Top 10:2025 A10 Mishandling of Exceptional Conditions](https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/)
- [PHP manual: Comparison operators](https://www.php.net/manual/en/language.operators.comparison.php)
- [MDN: Equality comparisons and sameness](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Equality_comparisons_and_sameness)
- [TypeScript TSConfig reference](https://www.typescriptlang.org/tsconfig/)
- [The Rust Programming Language: Error Handling](https://doc.rust-lang.org/book/ch09-00-error-handling.html)
- [CWE-843: Access of Resource Using Incompatible Type ('Type Confusion')](https://cwe.mitre.org/data/definitions/843.html)
