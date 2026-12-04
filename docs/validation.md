# Release validation · 0.1.0 · 2026-12-04

## Executed locally

| Surface | Check and result |
| --- | --- |
| Python CLI | The demo found K01 and K02 before correction and marked both corrected in the after-manifest. The three other declarations stayed passing. |
| Independent role walkthrough | A separate review agent followed the project skill, opened both manifests and reported the same two declarations and their lines. The guide now states that compare accepts two generated reports. |
| Static checks | Pod and six template kinds, inherited and overridden properties, unsupported inputs, reorder, resource identity, redaction and renames were exercised. |
| Architecture example | SQLite tests verified tenant-bound object selection, rejection after revocation and a single delivery after retry. This is a model of the queue boundary. |
| SARIF | Tests cover relative and indirect locations, rule indices, suppression metadata and omission of external paths. |
| Catalog and MCP | All 70 article paths and digests matched. A real stdio client initialized the server, listed the catalog resources, read the Oracle note and received a ranked result through a tool call. |
| Browser input layer | A real loopback HTTP fixture tested successful reading, redirect rejection, content type rejection and size limits. Scope checks reject external addresses, query strings and credentials. |
| Chromium | Three Playwright DOM tests are supplied. Local execution could not launch Chromium because the executable was absent and the binary download returned HTTP 403. The configured CI job installs Chromium and runs the tests. CI has not run in the new repository. The separate visual panel was not verified interactively. |
| Client adapters | Verified the project instruction files, eight TOML role definitions and eight Claude role definitions against the canonical briefs. Tested portable installation and reinstallation, including a collision with a locally edited skill. |
| DeepSeek Harness | Version 0.2.2-rc.5 composed the profile with default open_security_agent and the MCP entry. Booted the web service on loopback in an isolated temporary home. An unauthenticated HTTP request to its root returned 401. No provider login or model turn was used. |
| Codex, Claude Code, Cursor, Grok Build and Antigravity | Project formats and files were checked. Interactive model sessions in these five products were not exercised. |
| Package | Fresh extraction, compiled Python, packaged index, CLI, relative links and test suite checked before release. |

**Suite result:** 27 tests discovered, 24 passed, 3 optional Chromium tests skipped locally. The test suite targets Python 3.11+ with FTS5. The published measurement used Python 3.12.16 and SQLite 3.53.1.

## Reproduce

```bash
python3 -m open_security_agent demo
python3 tools/verify_release.py
python3 -m unittest discover -s tests -v
python3 evaluation/benchmark.py
```

For the optional runs, install requirements-mcp.txt and requirements-browser.txt in a venv, then run `python -m playwright install chromium` and `OPEN_SECURITY_AGENT_TEST_BROWSER=1 python -m unittest discover -s tests -v`. When optional packages are absent, their tests report a skip.

## Retrieval and coverage boundaries

The benchmark is single-process, warm local SQLite, with 15 labeled queries repeated 20 times. It excludes startup, model inference, user interaction and end-to-end engagement time. The labels are maintained by the project. Search quality for free-form questions, new domains or independent users remains unmeasured. [Cases](../evaluation/queries.json) · [Measured latency and individual rankings](../evaluation/results.json)

The 64 security notes and six architecture notes support manual reasoning across many domains. The deterministic manifest rules cover five Kubernetes declarations. Their pass count cannot be generalized to all Kubernetes controls. Browser evidence covers declared forms. SARIF evidence records an upstream tool's candidate. Account-level client access, deployment behavior, incident response time and comparative efficiency against other projects have not been benchmarked.

## Branding update

Open Security Agent was previously named Cutline Security. The CLI now uses `python3 -m open_security_agent`, and the MCP and agent identifiers use the open_security_agent prefix. The prior Harness startup test used the former name. The renamed profile was checked with configuration composition.

AWS adapter tests cover pagination, active and historical records, unknown public status, omission of raw fields and invalid or duplicate data. The AWS demo is synthetic.
