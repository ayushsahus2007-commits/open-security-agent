# HTTP parameter pollution and parser disagreement

## Control objective

A request can carry the same parameter twice (`?role=user&role=admin`), and stacks disagree on which one wins: some take the first, some the last, some join them. When a security control (a WAF, an authorization check, a signed-field validator) reads one occurrence and the application logic reads another, the control can be bypassed (CWE-235, CWE-436). The same disagreement appears between a proxy and an origin, and between a body parser and a query parser. The objective is to find where duplicate or array parameters change a decision, and make the whole path agree on one interpretation.

## Architecture and review signals

- A gateway, WAF or sidecar that inspects parameters before an origin that parses them differently.
- Code that reads a parameter as a scalar when the framework may hand it a list (`request.args.get` vs `getlist`), so an array silently collapses to the first or last value.
- Signed or integrity-checked fields where only one copy is validated.
- Mixing query, form and JSON sources for the same logical field, with different precedence.

## Defensive pattern

Normalise parameters at the edge: reject duplicates for security-relevant fields, or canonicalise to one occurrence before any check. Make the control and the application read the parameter the same way and from the same source. Validate against a schema that declares each field's type and arity, so an unexpected array is a rejection, not a silent coercion. Keep the proxy and the origin on parameter-handling rules that match.

## Verification

Send security-relevant parameters twice with conflicting values and observe which one the application acts on and which one any upstream control sees. Confirm a duplicate of an authorization or signed field is rejected or canonicalised. Confirm array input to a scalar field is refused. Record the decision the server made, not a bypass against a live control outside scope.

## Primary references

- [OWASP WSTG, Testing for HTTP Parameter Pollution](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE CWE-235: Improper Handling of Extra Parameters](https://cwe.mitre.org/data/definitions/235.html)
- [MITRE CWE-436: Interpretation Conflict](https://cwe.mitre.org/data/definitions/436.html)
