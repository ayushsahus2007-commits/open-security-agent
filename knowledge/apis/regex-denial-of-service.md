---
id: "apis-regex-denial-of-service"
domain: "apis"
title: "Regular expression denial of service (ReDoS)"
source_url: "https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS"
source_version: "OWASP ReDoS / PayloadsAllTheThings Regular Expression / OWASP Top 10:2025"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1333", "CWE-400"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V1", "V2"]
attack_ids: ["T1499.003"]
related_ids: ["apis-rate-limiting-resource-exhaustion", "foundations-theory-of-computation", "offensive-source-to-sink-taint-slicing"]
---
# Regular expression denial of service (ReDoS)

## Control objective

A regular expression with ambiguous, nested or overlapping quantifiers (`(a+)+`, `(.*)*`, `(\w+\s?)*`) can take time that grows exponentially with the input on a backtracking engine. One crafted string a few hundred characters long can pin a CPU core for seconds or minutes, and a handful of requests take a service down (CWE-1333, CWE-400). The dangerous patterns are often in input validators, log parsers and sanitisers — the very code meant to protect the application — and in regexes pulled from a dependency. The objective is to find user-reachable regexes with catastrophic backtracking and either rewrite them or run them on a safe engine.

## Architecture and review signals

- Regexes applied to request data: validators for e-mail, URL, phone, markup; search and filter expressions; log and user-agent parsing.
- Patterns with nested quantifiers, a quantified group that can match the same text more than one way, or alternation with overlapping branches, especially before a character the input can withhold.
- User-supplied patterns compiled and run by the server.
- A language with a backtracking engine (JavaScript, Python `re`, Java, .NET default) rather than a linear automaton (RE2, Rust `regex`, Go `regexp`).

## Defensive pattern

Prefer a linear-time engine (RE2, Rust `regex`, Go `regexp`) for anything that touches input. Where the backtracking engine stays, rewrite patterns to remove nested and overlapping quantifiers, anchor them, and bound repetition; replace a regex with a simple parser where one will do. Cap input length before matching and apply a match timeout. Never compile a user-supplied pattern. Scan dependencies for known-vulnerable patterns.

## Verification

Review each user-reachable regex for nested or overlapping quantifiers; for a suspect one, measure match time as input length grows and confirm it stays linear, or that a timeout and length cap bound it. Confirm user-supplied patterns are rejected. Treat a worst-case string as a measurement input, kept short, not as an attack against a shared system. Pair with the rate-limiting note for the resource-exhaustion controls.

## Primary references

- [OWASP, Regular expression Denial of Service (ReDoS)](https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS)
- [MITRE CWE-1333: Inefficient Regular Expression Complexity](https://cwe.mitre.org/data/definitions/1333.html)
- [Google RE2, a linear-time regular expression engine](https://github.com/google/re2)
