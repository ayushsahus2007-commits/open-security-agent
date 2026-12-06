---
id: "data-export-lifecycle"
title: "Data export, deletion, and backup authorization"
domain: "data"
source_url: "https://asvs.owasp.org/"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-862", "CWE-359"]
owasp_ids: ["A01:2025"]
asvs_chapters: ["V8", "V14"]
attack_ids: []
sha256: "13c66aa8f7ef28417a091d577f2423015cc8eafb7b2092cc3b88925251bc9ddc"
---
# Data export, deletion, and backup authorization

## Control objective

An export is a new copy with its own owner, visibility, and retention. A deletion is complete only against the declared retention policy, including asynchronous replicas and backups. A worker needs explicit authority to emit an artifact and readers need authorization when requesting delivery.

## Verification

Create fabricated records in two tenants and request a scoped export. Confirm the worker emits only the requested tenant's fields. Record the permitted reader, effective expiry, and disposition when ownership changes while a job is queued. Validate dismissal or revocation against the service's stated policy. Restore a synthetic backup and confirm that tombstones or approved retention exceptions are reapplied according to the same inventory.

## Safe design

Bind artifacts to a server-issued job and tenant identifier. Exports need an explicit field allowlist and audit record. Plan expiry and cleanup for both successful and abandoned jobs. Record where recipient copies are outside the application's control and where recovery obligations prevent immediate physical removal.

## Primary reference

- [Project guidance](https://asvs.owasp.org/)
