# Source-to-sink taint slicing for injection review

## Control objective

Injection, SSRF, path traversal and unsafe deserialization share one shape: a value an attacker controls travels, unchanged or insufficiently constrained, from where the application receives it to a call that interprets it. A pattern match on the sink alone produces noise, because most `execute`, `open` and `requests.get` calls receive constants or trusted data. A pattern match on the source alone says nothing about impact. The useful unit of review is the path between them: which request field, route parameter or agent-tool argument reaches which sensitive call, through which functions, and whether anything on the way constrains it. The objective is to produce those paths deterministically, mark the ones that pass a sanitizer for the category in question, and leave a short list for a human or agent to confirm.

## Architecture and review signals

- Request accessors (`request.args`, `request.GET`, `req.body`, `req.query`), route-handler parameters and MCP or agent-tool arguments as untrusted sources. Agent tools are a source like any HTTP field: a model can be steered to pass attacker text into them.
- String building into SQL (`+`, f-strings, template literals) instead of bound parameters, shell strings with `shell=True`, `eval` and `exec`, `pickle` or `yaml.load` without a safe loader, outbound HTTP with a request-supplied URL, and file paths built from request data.
- Helpers that hide the sink: a `build_query(term)` or `run(host)` in another module. The flow crosses a function boundary, which a single-file scan misses.
- Sanitizers that do not match the sink. `secure_filename` constrains a path but not the content of the uploaded file that is then deserialized; an `int()` conversion makes any later sink safe.
- Typed or schema-validated parameters (`int`, `UUID`, a Pydantic model) that constrain input before it reaches code.

## Defensive pattern

Bind parameters for every query, pass argument lists without a shell, never deserialize untrusted data with a loader that can construct objects, and resolve outbound URLs and file paths against an allowlist or a fixed root. Convert input to the narrowest type at the boundary and validate it against a schema there, so the constraint is visible in the handler signature. Treat agent-tool arguments as untrusted input with the same rules. Keep sinks behind a small number of reviewed helpers, so the number of paths to audit stays small.

## Verification

Run `python3 -m open_security_agent taint-slice --scope <dir>`. Python is read with the standard-library `ast` module and flows are followed through assignments, string building and calls into repository functions up to depth four, with `Class.method` calls resolved to the named class. JavaScript and TypeScript are followed within one file. Each finding names the source, the sink, the chain of functions and the sanitizers that apply to that sink category; a sanitized flow is reported as `review`, not dropped. Confirm each unsanitized path by reading the chain, write a regression test that feeds a fictional value through the same path, and check the fix by re-running the slice. Dynamic dispatch, reflection and cross-file JavaScript calls are not followed, so an empty result is not proof of safety.

## Primary references

- [OWASP Top 10, Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [MITRE CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [MITRE CWE-918: Server-Side Request Forgery](https://cwe.mitre.org/data/definitions/918.html)
