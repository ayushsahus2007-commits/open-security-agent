---
id: "mobile-android"
title: "Android, IPC, sandbox and storage"
domain: "mobile"
subdomain: "android"
source_id: "android"
source_url: "https://source.android.com/docs/security/app-sandbox"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["mobile-ios"]
cwe_ids: ["CWE-926", "CWE-927"]
attack_ids: []
language: "en"
sha256: "a3488e40f23679cc217b126a6bb5c67d74660e86847686344542f826c7858aae"
---
# Android, IPC, sandbox and storage

## Technical overview and architecture

The UID of the app and SELinux impose sandbox. Intents, Binder and providers cross the border. Keystore and storage have different policies per device and user.

## Prerequisites

 Identify minSdk/targetSdk, merged manifest, signature, providers, WebViews and network configuration.

## Invariants and trust boundaries

 Exported components need explicit need and authorization. Caller identity should tie IPC to sensitive operations. Keys follow authentication and backup policy.

## Failure classes, evidence, and false positives

Flavors change exported, debuggable and pinning. Fixtures with signed test app may have different production permissions.

## Authorized assessment and evidence interpretation

Review own APK, merge manifest, effective attributes, simulated IPC logs and backup rules. Validate benign calls of two fictitious emulator profiles.

## Mitigation, contextual impact, and retesting

Restrict export, validate caller and URI scope, protect local data and retest cold start, restore and profile change. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

 Hardware-backed warranty depends on device and configuration. Build debug and release require independent evaluation.

## Primary references

- [Primary reference](https://source.android.com/docs/security/app-sandbox)

## Related article

- [iOS, Entitlements, Keychain and Transport](ios.md)
