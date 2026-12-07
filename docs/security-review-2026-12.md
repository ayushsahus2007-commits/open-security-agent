# Security and completeness review, December 2026

This review covered the Python package, the MCP server, the installer, the CI and release workflows, the knowledge catalog and the agent briefs. It also compared the catalog with the standards current on 6 December 2026. The first half lists what changed as a result. The second half lists what is still open, in priority order.

## What changed

### Correctness and input handling

| Area | Before | Now |
| --- | --- | --- |
| Finding identity | A finding whose location was not echoed back (absolute, Windows-style or non-ASCII path) took its ID from its position in the export. Removing another entry shifted the position, so `retest` could report a still-present vulnerability as `review-ready`. | The ID uses a digest of the reported location and never the position. Common repository paths such as `app/(auth)/[id]/page.tsx` and `packages/@scope/x` are kept as paths. |
| Windows | Every `--scope` command refused to run. Output through a pipe failed on characters outside the legacy code page. A fresh clone with Git for Windows defaults failed the catalog integrity checks because of line-ending conversion. | The scoped reader works on Windows and refuses symbolic links, junctions, device names and alternate data streams. Output is UTF-8. `.gitattributes` fixes line endings. |
| Reflected text | SARIF `tool`, `rule` and `level`, and the AppArmor annotation suffix, were copied into reports unchecked, so a crafted input could place a sentence in front of the agent. | These fields are echoed only when they are short identifiers. |
| Parsing | Scanner exports accepted repeated JSON keys. Four CLI commands read files with no size cap. An empty Checkov summary raised an error. A UTF-8 byte-order mark broke telemetry input. | Repeated keys are rejected. Every read is bounded and refuses devices and pipes. The empty summary is an empty report. The byte-order mark is accepted and UTF-16 gets a clear error. |
| Installer | The symlink guard missed Windows junctions, so files could be written outside the project. | Junctions are refused. |
| Packaging | The source distribution omitted one example module. | Included. |

### Pipeline and repository

- Every workflow action is pinned to a commit SHA, including the PyPI publish action that runs with `id-token: write`. Release build tools are version-pinned.
- Dependabot proposes action and pip updates after a seven-day cooldown.
- CodeQL scans Python, JavaScript and the workflows on push, on pull requests and weekly.
- A Windows job runs the suite and a scoped command through a pipe.
- The first six Dependabot updates were reviewed and merged: each pinned commit was matched to its signed upstream release tag, and the suite passed on Linux and Windows with all of them together.
- A test rebuilds the catalog from the notes and compares it with the committed SQLite file.
- Private vulnerability reporting and Dependabot alerts are enabled. `SECURITY.md` states scope, supported versions and what the evidence digests prove.

### Knowledge and capability

- Seven notes were added: post-quantum migration, cryptographic inventory and crypto-agility, algorithm selection and password hashing, MCP tool poisoning and server trust, agent memory poisoning and exfiltration, release integrity and dependency cooldowns, and HTTP request smuggling. The catalog indexes 112 notes and the retrieval benchmark has 48 cases.
- `crypto-inventory` (CLI and MCP) lists cryptographic algorithm names in one scoped text file and classes each as quantum-vulnerable, classically weak, pre-standard post-quantum, post-quantum or hybrid key exchange. It reports a label and a line number and never echoes the source.
- Post-quantum readiness is a baseline of every review. "Cryptography and post-quantum readiness" is a review area in every coverage ledger and assessment plan, so leaving it out shows as not reviewed. The Red, Yellow, Purple, Security Review and Security Builder briefs, the shared agent rules, the discovery skill, the checklist and the roadmap require a cryptographic inventory, treat classical-only key exchange for long-lived data as a finding, and require crypto-agile, hybrid or post-quantum designs for new work.
- Corrupted terms were fixed in three notes (`seccomp`, `kubelet`, `handshake`).

The suite grew from 59 to 77 tests.

## What is still open

### High priority

1. **Install commands run the head of `main`.** The README, the client guide and the rule file written by the installer use `uvx --from git+https://...` with no tag. Every user executes whatever was pushed last. Cut a tagged release for each version and pin the documented commands to it, or publish to PyPI and install by version. The only tag today is `v0.2.0` while the package is 0.4.3.
2. **Sixty-two notes use the older machine-translated layout.** Several contain wrong terms that break search or mislead, for example "mismapped clay" for claim and "CVS" for CVSS in `identity/adcs-federation.md` and `governance/cve-prioritization.md`. Rewrite them in the layout of the newer notes: control objective, review signals, defensive pattern, verification, references.
3. **Six notes cite a reference that does not match their subject**, for example `cryptography/pki-rotation.md` citing the HKDF RFC and `cryptography/aead-kdf.md` citing the PKIX RFC. Nineteen notes carry `source_version: "CWE 5.0"`, which is not a CWE release.
4. **Skill reference bundles ship only the older notes.** `cybersec-ai-mcp` omits the prompt-injection notes, `cybersec-dependencies` omits dependency confusion, and `cybersec-web-api` omits every injection note. The discovery skill tells agents to load skills for identity, data, cryptography and mobile, and none exist.

### Medium priority

5. **Coverage gaps in the catalog.** No note yet for TLS configuration and certificate lifecycle, key management with KMS and HSM, secrets management, passkeys and session cookies, cloud IAM privilege-escalation paths, container escape, model supply chain, ransomware resilience and restore testing, privacy regulation, or side channels. `docs/security-roadmap.md` lists BOLA and ATT&CK mapping that no note covers, and no note carries an ATT&CK technique ID.
6. **Standards alignment.** Map notes to OWASP Top 10:2025, the OWASP LLM, Agentic and MCP lists, and ASVS 5.0 chapter numbers in front matter, so coverage can be measured per category.
7. **Cryptographic inventory depth.** `crypto-inventory` matches names in one file. It does not emit a CycloneDX CBOM, read certificates or keys, or check what a live endpoint negotiates. A validated CBOM export and a checker for TLS and SSH configuration files are the next steps.
8. **Windows scoped reader race.** Windows has no call that opens a path without following links, so a local process that swaps a directory between the check and the open could redirect a read. The documentation states this. Opening with a handle and checking the final path would close it.
9. **Gitleaks binary trust.** `scan-secrets` trusts the supplied binary after checking its version string. Checking its SHA-256 against the official release digests would bind it to the reviewed build.
10. **Retrieval evaluation.** Nine domains have no query in `evaluation/queries.json`: binaries, cloud, foundations, governance, iot-ot, malware, mobile, purple and systems.

### Low priority

11. Release artifacts carry no build provenance or signature, and there is no SBOM for the package.
12. Release build tools are version-pinned but not hash-pinned.
13. The browser review tool launches Chromium without requesting the sandbox explicitly. This was read, not tested.
14. The GitHub Pages copy of the site fails to deploy with "try again later" when several pushes land within a few minutes. Re-running the job succeeds. The project site is served from the custom domain and is unaffected.

## Quantum computing and this toolkit

The useful work is classical: find RSA, elliptic-curve and Diffie-Hellman use, plan the move to ML-KEM and ML-DSA, and confirm hybrid key exchange on endpoints that carry long-lived secrets. NIST IR 8547 deprecates the quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035.

Quantum hardware offers no practical gain for a review toolkit that runs on a developer machine. Publicly reported machines have on the order of tens of logical qubits, there is no usable quantum speed-up for code search or scanning, a quantum random number generator adds nothing over the operating system generator, and quantum key distribution does not apply to local analysis.

## Method and limits

Three read-only passes produced the findings: a code and pipeline review with reproduction scripts, a catalog audit that read 85 of 98 notes in full, and a standards survey from primary sources. Each code fix has a regression test, and the suite runs on Linux and Windows in CI. Facts in the new notes come from sources fetched during the survey; every external link in them was checked. The MCP server was exercised through its test suite, not against a live client. The catalog audit judged content by reading and did not measure retrieval quality beyond the benchmark.

## Status at release 0.5.0

Closed since this review was written:

- Item 1: documented install commands use the tagged release, a test fails if one runs the default branch, and each release carries the wheel and source archive with a build provenance attestation.
- Items 2 and 3: the 62 older notes are rewritten in the current layout with matching references. No note carries `CWE 5.0`.
- Item 4: skills bundle the current notes, a test keeps the copies in sync, and the discovery skill names only skills that exist.
- Item 5: notes now cover TLS configuration and certificate lifecycle, key management, secrets management, passkeys, cloud IAM escalation paths, container escape, model supply chain, ransomware resilience, LGPD and GDPR, and side channels. 99 distinct ATT&CK techniques are mapped, each checked against attack.mitre.org.
- Item 6: every note declares OWASP Top 10:2025, ASVS 5.0 and ATT&CK mappings. See [standards coverage](standards-coverage.md).
- Item 7, in part: `crypto-inventory` scans directories, exports a CycloneDX 1.7 CBOM and reads TLS and SSH handshake evidence.
- Item 11, in part: releases are attested. There is still no SBOM for the package.

New evidence: three [case studies](case-studies/README.md) on public projects. They found that a directory inventory stopped after 250 files, which is fixed, and list what the tool still misses.

The package is on PyPI since 0.5.0, published through Trusted Publishing with no stored token. See [the publishing guide](publish-pypi.md).

Release 0.7.0 closed the remaining code items:

- Item 7: `crypto-inventory` reports weak key sizes, disabled TLS verification, JWT `none` and mixed algorithm families, the size of RSA public keys in PEM blocks and the position of private key blocks.
- Item 8: the Windows scoped reader checks the final path of the opened handle.
- Item 9: `scan-secrets` runs a Gitleaks binary only when its SHA-256 matches the official 8.30.0 release.
- Item 10: every knowledge domain has retrieval queries. 72 of 72 positive queries return the expected note first.
- Items 11 and 12: releases carry build provenance and a CycloneDX SBOM, and the release build tools are pinned by hash.
- Item 13: the browser review tool requests the Chromium sandbox.
- `review-manifests` reviews a directory of JSON and YAML manifests in one run, covering workloads, RBAC, Service, Secret and NetworkPolicy objects.

Still open:

- Helm and Go templates are not rendered. Render a chart before reviewing it.
- The misuse signals are line patterns, not data-flow analysis.
- No use by an outside team has been reported yet.
