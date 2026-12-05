# Sessions, origin and browser-server trust boundaries

## Technical overview and architecture

The browser applies policy of origin, transport, cookies and CSP. The backend applies authorization, validates parameters and controls egress. Parsers inserts data into different SQL, HTML, URL and template contexts.

## Prerequisites

Invent identity, cookies, CSP, CORS, rendering and functions that seek URLs. Register configuration by environment.

## Invariants and trust boundaries

Sessions need renewal after privilege change. Each sink requires typed parameter or contextual encoding. Backend fetches require destination policy applied also after resolution and redirect.

## Failure classes, evidence, and false positives

Cookie shared between subdomains expands the boundary. CSP Report-Only generates evidence of observed policy. Check-then-write transitions without atomicity weaken business rules.

## Authorized assessment and evidence interpretation

Review routes and sinks in your own code. Use benign entries, profile matrix tests, and concurrent fixture transactions to check balance or quota limits.

## Mitigation, contextual impact, and retesting

Use parameterized APIs, cookies with minimal scope, origin validation when applicable, controlled egress and transactional restrictions. Retest session change, timeout, competition and denied states. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

CORS conditions reading between sources and authorization remains on the server. CSP limits the impact of certain failures. Check actual browser profile and extensions effects.

## Primary references

- [Primary reference](https://owasp.org/www-project-application-security-verification-standard/)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc9110.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc6265.html)

## Related article

- [HTTP Consistency, parsers and shared cache](web-http-cache.md)

Origin in CyberSec 2.0.2: `web-sessions-and-origins`. The primary source and applicable versions are in the text. SHA-256 of the original body: `22f816063b591e21a4d79c6e7d77e6e154524d3a59c466542b0e974c57e7b7bf`.
