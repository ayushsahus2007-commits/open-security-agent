---
id: "web-deserialization-prototype-pollution"
domain: "web"
title: "Insecure deserialization, object injection and prototype pollution"
source_url: "https://cwe.mitre.org/data/definitions/502.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V1"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-502", "CWE-1321", "CWE-915"]
owasp_ids: ["A08:2025"]
asvs_chapters: ["V1", "V15"]
attack_ids: ["T1190"]
related_ids: ["apis-mass-assignment-data-exposure", "web-command-code-injection"]
---
# Insecure deserialization, object injection and prototype pollution

## Control objective

Deserialization and recursive object-merge flaws allow untrusted data to instantiate arbitrary types, invoke gadget chains, or mutate shared object prototypes (`__proto__`, `constructor`, `prototype`). Inventory every serialization boundary: cookies, session stores, caches (Redis/Memcached), message queues, RPC payloads, YAML/XML parsers, and deep-merge utilities in JavaScript/TypeScript.

## Architecture and review signals

- Native object deserializers exposed to untrusted or shared-cache inputs: Python `pickle`/`marshal`/`yaml.load`, Java `ObjectInputStream`/`XMLDecoder`, PHP `unserialize`, .NET `BinaryFormatter`, Ruby `Marshal.load`.
- Recursive merge, clone, path-set, or query-string parser helpers in Node.js/browser code that assign keys onto plain objects without blocking `__proto__`, `constructor`, and `prototype`.
- Deserialized tokens or cache entries that lack cryptographic integrity checks (HMAC/AEAD) or schema validation before hydration.

## Defensive pattern

Use data-only formats (JSON, Protocol Buffers, MessagePack without custom type tags) validated against an explicit strict schema. Use `yaml.safe_load` instead of `yaml.load`. In JavaScript/TypeScript, use `Object.create(null)` or `Map` for untrusted key-value maps, reject forbidden prototype keys in any merge/assign helper, and validate incoming objects with schema validators that strip unknown keys. Sign and verify any client-held state with AEAD or HMAC before parsing.

## Verification

Add unit tests passing a JSON object with `__proto__` and `constructor.prototype` keys to merge/config handlers and assert that `({}).polluted` remains `undefined`. Verify static checks confirm zero calls to unsafe native deserializers on untrusted inputs and that cache/queue payloads enforce schema validation.

## Primary references

- [MITRE CWE-502](https://cwe.mitre.org/data/definitions/502.html)
- [MITRE CWE-1321](https://cwe.mitre.org/data/definitions/1321.html)
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
