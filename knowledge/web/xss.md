---
id: "web-xss"
domain: "web"
title: "Cross-site scripting (XSS) and safe rendering"
source_url: "https://cwe.mitre.org/data/definitions/79.html"
source_version: "CWE 5.0"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-79"]
owasp_ids: ["A05:2025"]
asvs_chapters: ["V1", "V3"]
attack_ids: ["T1189"]
related_ids: ["web-sessions-and-origins"]
sha256: "c74bff35abcf50b5250e9d2d88b79fb121d77a3016c9dadea3a6a740e8151fdc"
---
# Cross-site scripting (XSS) and safe rendering

## Control objective

Cross-site scripting (XSS) can occur when application data reaches a browser context interpreted as markup or script. Trace stored and reflected data, client-side rendering, rich-text previews, and third-party components to the specific sink.

## Defensive pattern

Render plain text using `element.textContent = label` or framework auto-escaping. Use context-specific handling for URLs and attributes. Allow rich HTML only through a maintained sanitizer configured for the application's allowed elements and attributes. Use CSP as an additional control and verify its effective headers.

## Verification

Use inert text with angle brackets, quotation marks, and ampersands. Assert the exact text and the absence of child elements in the resulting DOM. For approved rich HTML, test preserved formatting and rejected elements separately. Record the DOM and policy assertions alongside the rendering call site.

## Primary reference

- [MITRE CWE-79](https://cwe.mitre.org/data/definitions/79.html)
