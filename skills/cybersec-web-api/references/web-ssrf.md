# Server-side request forgery (SSRF) and outbound policy

## Control objective

Server-side request forgery (SSRF) arises when a caller influences a destination reached with server-side network authority. Inventory URL previewers, webhook verification, importers, image processors, and downstream redirect handling.

## Defensive pattern

Prefer a server-side destination registry keyed by a tenant-authorized identifier. When arbitrary external URLs are necessary, centralize allowlist, scheme, redirect, resolution, and address checks in an outbound service. Enforce egress independently of the URL parser. Preserve the same destination decision through connection establishment and every redirect.

## Verification

Use a fake resolver and an instrumented transport with a small allowlist. Assert that unknown destinations and denied redirect decisions never reach the transport. Confirm that the authorized synthetic endpoint works. Record the policy result and the transport call count. Cluster and cloud egress enforcement need separate evidence.

## Primary reference

- [MITRE CWE-918](https://cwe.mitre.org/data/definitions/918.html)
