---
id: "sistemas-windows-token"
title: "Windows, service access and protection tokens"
domain: "sistemas"
subdomain: "windows-token"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["sistemas-linux-confinamento"]
cwe_ids: ["CWE-269", "CWE-250"]
attack_ids: []
language: "en"
sha256: "70298db140aeeb6239815a11d4bbbcaa3fe22db59855c2493109986fb3530d19"
---
# Windows, service access and protection tokens

## Technical overview and architecture

Processes operate with tokens that carry SIDs and privileges. ACLs govern resources. Integrity levels and virtualization-based isolation add boundaries where supported.

## Prerequisites

Collect Windows version, services, accounts, logon types, ACLs, VBS configuration and events.

## Invariants and trust boundaries

The service execution path and its assets need ACL compatible with your identity. Audit must distinguish configuration change, login and process creation.

## Failure classes, evidence, and false positives

Inheritance of ACL, legacy services and unapplied policy can create unexpected effective permissions. Legitimate updates also change services.

## Authorized assessment and evidence interpretation

Review snapshot exported service, signature and fictitious process tree. Compare desired configuration and obtained after reboot authorized on VM.

## Mitigation, contextual impact, and retesting

Use dedicated identity, restrictive ACL, applicable version protection and audit policy aligned. Retest signed update and expected denials of common users. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

VBS state depends on hardware, build and policy. Correlate events by host, boot and collection.

## Primary references

- [Primary reference](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)

## Related article

- [Linux, services and isolation composition](linux-confinamento.md)
