---
id: "web-path-traversal-file-upload"
domain: "web"
title: "Path traversal, archive extraction and file upload boundaries"
source_url: "https://cwe.mitre.org/data/definitions/22.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V5"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-22", "CWE-73", "CWE-434"]
owasp_ids: ["A01:2025", "A06:2025"]
asvs_chapters: ["V5"]
attack_ids: ["T1190", "T1505.003"]
related_ids: ["web-xss", "systems-linux-confinement"]
---
# Path traversal, archive extraction and file upload boundaries

## Control objective

File operations fail when untrusted input influences a filesystem path, archive destination, or stored media type without canonical root confinement. Audit every download endpoint, static file handler, template loader, archive extractor (ZIP, TAR), and user upload pipeline. Treat filenames, multipart headers, symlink targets, and nested archive entries as untrusted data.

## Architecture and review signals

- User-supplied filenames or relative paths joined with string concatenation or `os.path.join` without post-resolution root verification.
- Archive extraction loops that write `entry.name` directly to disk (Zip Slip) or preserve symlinks pointing outside the extraction root.
- Uploads stored inside a web-accessible document root, served with `Content-Type` derived from the client, or processed by image/PDF/SVG libraries with active scripting enabled.
- Dual-parser mismatches where a reverse proxy or CDN normalizes `..`, `%2e%2e`, or backslashes differently from the application.

## Defensive pattern

Derive storage keys from random opaque identifiers (such as UUIDs) and keep original filenames strictly as metadata. When a path must be resolved under a base directory, canonicalize both base and target (`Path.resolve(strict=False)`), reject symlinks, and verify `target.is_relative_to(base)`. Store uploads in an isolated object store or dedicated non-executable domain with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, strict size limits, and server-side magic-byte/parser validation.

## Verification

Write regression fixtures testing a normal filename, a path containing parent-directory segments, a symlink pointing outside the root, and an archive entry with a relative traversal path. Assert that every out-of-root candidate is rejected before disk write and that stored files cannot execute script in the application origin. Evidence is the canonicalization check, upload handler location, and passing unit tests.

## Primary references

- [MITRE CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- [MITRE CWE-434](https://cwe.mitre.org/data/definitions/434.html)
- [OWASP ASVS 5.0 V5 File Handling](https://owasp.org/www-project-application-security-verification-standard/)
