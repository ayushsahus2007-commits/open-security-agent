---
id: "foundations-theory-of-computation"
domain: "foundations"
title: "Automata, protocols, and limits of analysis"
source_url: "https://cwe.mitre.org/data/definitions/1333.html"
source_version: "CWE-1333 / OWASP ReDoS / RE2, Go regexp and .NET regular expression documentation"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1333", "CWE-407", "CWE-674", "CWE-436", "CWE-409"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V1", "V2"]
attack_ids: ["T1499.004"]
related_ids: ["foundations-protocols", "web-open-redirect-url-parsing", "web-xxe-unsafe-parsers", "apis-rate-limiting-resource-exhaustion"]
---
# Automata, protocols, and limits of analysis

## Control objective

Every input format is a language and every validator is a recogniser for it. Trouble starts when the recogniser is slower or more permissive than the language requires: a backtracking regular expression that takes exponential time on a crafted string (ReDoS), a recursive parser with no depth bound, or a hand-written check that accepts a different language than the component that later consumes the data (a parser differential). The same theory limits tools: by Rice's theorem no analyser decides every non-trivial property of arbitrary programs, so each scanner trades missed bugs against false alarms. Inventory every regular expression applied to untrusted input, every parser and decoder, and every place where data is validated and then parsed again.

## Architecture and review signals

- Nested or overlapping quantifiers such as `(a+)+`, `(a|a)*`, `(.*)*` or `(\w+\s?)+$` in backtracking engines (PCRE, Python `re`, Java, JavaScript, the default .NET engine) applied to input of unbounded length.
- Regular expressions used to validate languages that are not regular: HTML, nested brackets, URLs; blocklists of forbidden substrings.
- Recursive parsers and deserialisers with no limit on depth, size or element count; entity or alias expansion; decompression with no output cap.
- Two recognisers for one input: a validator and a consumer that use different libraries or normalisation, or validation performed before percent, Unicode or Base64 decoding instead of after.
- "Scanner clean" offered as assurance with no statement of the rules run, the code covered and the bug classes the tool cannot see.

## Defensive pattern

Define the input language explicitly as a grammar or schema and use the weakest recogniser that suffices. For regular languages use an engine with a linear-time guarantee: RE2, Go `regexp`, the Rust `regex` crate or .NET `RegexOptions.NonBacktracking`. Where a backtracking engine must stay, cap the input length before matching and set a match timeout. For context-free formats use a maintained parser with explicit limits on depth, size, count and expansion ratio.

Recognise the whole input before acting on any of it, reject instead of repairing, and pass the parsed structure onward, never the original string. Treat analysis output as evidence with stated limits: record what was scanned and with which rules, and measure the tool against seeded bugs.

## Verification

For each regular expression on untrusted input, time it against strings of growing length (1,000, 10,000 and 100,000 repetitions of the ambiguous fragment followed by a character that forces a mismatch) and assert that time grows linearly and stays inside the request budget. Fuzz every parser with extreme depth and size and expect a clean error with bounded memory. Run a differential test of validator against consumer on a shared corpus; an input that one accepts and the other interprets differently is a finding. Seed known-vulnerable fixtures into the code base and record which ones each scanner reports.

## Primary references

- [CWE-1333: Inefficient Regular Expression Complexity](https://cwe.mitre.org/data/definitions/1333.html)
- [OWASP: Regular expression Denial of Service (ReDoS)](https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS)
- [RE2: Why RE2](https://github.com/google/re2/wiki/WhyRE2)
- [Go regexp package](https://pkg.go.dev/regexp)
- [.NET: Best practices for regular expressions](https://learn.microsoft.com/en-us/dotnet/standard/base-types/best-practices-regex)
- [LangSec: Language-theoretic Security](https://langsec.org/)
