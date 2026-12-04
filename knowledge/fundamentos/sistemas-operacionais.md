---
id: "fundamentos-sistemas-operacionais"
title: "Processes, protection and policies in the operating system"
domain: "fundamentos"
subdomain: "sistemas-operacionais"
source_id: "ostep"
source_url: "https://pages.cs.wisc.edu/~remzi/OSTEP/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.653228+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["sistemas-linux-confinamento"]
cwe_ids: ["CWE-403", "CWE-269"]
attack_ids: []
language: "en"
sha256: "bc1430e6b91f7b0644b59a705cc0e520846c546f22b72ad9542c3705b08699f8"
---
# Processes, protection and policies in the operating system

## Model and invariant

The OS separates process, identities, access rights and persistent resources. An open descriptor has authority in the object itself. Revoke the opening policy can leave an already acquired descriptor usable, according to implementation.

## Border of trust and interpretation

Distinguishing reference possession, visible namespace, requested right, LSM authorization cache and decision. Child processes may inherit status that the surface check of the configuration does not show.

## Validation with synthetic evidence

Compare pre and post-restart snapshot of a test service with benign descriptors. Identify what the output proves about the current state and what depends on the process creation configuration. Register entries, environment version, expected results, observed and sample limitations.

## References

- [Primary source](https://pages.cs.wisc.edu/~remzi/OSTEP/)
- [Application to safety](../sistemas/linux-confinamento.md)
