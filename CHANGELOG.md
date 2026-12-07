# Changelog

## 0.8.0 (2026-12-07)

### Added

- `discover` Phase 0 offline repository fingerprinter (`open-security-agent/discovery@1` -> `assessment-input@1`) mapping stacks, HTTP/RPC/CLI entry points, sensitive sinks, and a Hypothesis Task Tree without reflecting source code or secrets.
- `validate-findings` CLI and `validate_findings` MCP tool enforcing explicit authorization, concrete `source_to_sink` reachability, adversarial `disproof_attempt`, and zero confirmed severity on `needs-validation` findings.
- `trivy`, `nuclei` (JSON array and JSONL), and `kubescape` normalizers in `scan` and the MCP server.
- `skill-audit` static pre-install auditor for `SKILL.md`, `*.mdc`, plugin/MCP manifests, and bundled scripts detecting prompt overrides, hidden Unicode, download-and-execute chains, unpinned launchers, and credential exfiltration.
- `sigma-check` CLI and `sigma_check` MCP tool validating Sigma YAML/JSON rules against `S01`–`S06` (metadata, logsource, condition/selection integrity, false positives, MITRE ATT&CK tags, and unbounded wildcard hazards).
- `soc-correlate` (`soc_correlate` MCP) 15-minute Wazuh/Suricata/OCSF alert fusion using hashed entity keys, plus `verify-workflow` (`verify_workflow` MCP) hash-chained investigation ledger verification with staleness and human-approval gates.
- `pqc-plan` five-wave NIST IR 8547 / UK NCSC / CNSA 2.0 post-quantum migration planner combining production CBOM, crypto misuse signals, handshake evidence, and X.509 horizons.
- Six new indexed knowledge notes (142 total): `cryptography-pqc-side-channels-implementation`, `cryptography-pqc-tokens-jose-cose-pki`, `offensive-white-box-reachability-hypothesis-trees`, `ai-skill-and-plugin-supply-chain-auditing`, `detection-agentic-soc-alert-fusion-and-auto-defense`, and `foundations-agentic-engineering-tdd-and-graphs`.

### Changed

- Synced role briefs across `agents/`, `.claude/agents/`, and `.codex/agents/` for Red, Security Review, Blue, and Purple teams to integrate the new deterministic tools.
- Expanded `docs/comparative-review.md` across 65+ reference projects and expanded retrieval benchmarks to 94 FTS queries (91/91 top-1, 3/3 abstentions) and 15 cited retrieval cases (11/11 top-1, 4/4 abstentions).

## 0.7.0 (2026-12-07)

### Added

- `review-manifests --scope <dir>` reviews every Kubernetes object in a directory in one run: workloads and cluster objects, JSON and, with the `yaml` extra, multi-document YAML. It reports counts per rule, the objects that need review, unsupported kinds and skipped templates.
- `crypto-inventory` reports misuse signals a name match cannot see: RSA and Diffie-Hellman keys below 2048 bits requested in code or configuration, TLS certificate verification switched off, the JWT `none` algorithm, verifiers that mix HMAC and public-key JWT algorithms, the real size of RSA public keys in PEM blocks, and the position of private key blocks. The source text is never echoed.
- Translations, lockfiles, vendored and built output are classed as `generated-or-data` and skipped by `--production-only`. On the Juice Shop case study this takes the production candidates from 161 to 22.
- `scan-secrets` runs a Gitleaks binary only when its SHA-256 matches an executable from the official 8.30.0 release.
- Each release carries a CycloneDX SBOM of the package.

### Fixed

- The 0.6.0 changelog and release notes lost their code formatting. They are restored.
- On Windows the scoped reader checks the final path of the opened handle, closing the check-then-open race.

### Changed

- Release build tools are pinned by hash.
- The browser review tool requests the Chromium sandbox.
- The retrieval benchmark covers every knowledge domain.

## 0.6.0 (2026-12-07)

### Added

- `crypto-inventory` classifies scanned files as `production` or `test-or-doc`, records `in_comment` per candidate, reports a separate `production_summary`, and adds `--production-only` and `--ignore-comments` to cut test, fixture, documentation and comment noise.
- `review-cluster` and `retest-cluster` commands (and `review_cluster` / `retest_cluster` MCP tools) with seven cluster-policy rules (C01 to C07) covering Kubernetes Role, ClusterRole, RoleBinding, ClusterRoleBinding, Service, Secret, NetworkPolicy and List manifests without echoing secret keys or values.
- WebRTC security note (`networking-webrtc-media-signaling`), completing 17 of 17 chapters of OWASP ASVS 5.0 in [docs/standards-coverage.md](docs/standards-coverage.md).

### Improved

- Kubernetes workload rules K07 to K16 populate sanitized non-null `observed` summaries, and K07 and K12 point directly to the offending `/volumes/<idx>` and `/ports/<idx>/hostPort` JSON locations.

## 0.5.1 (2026-12-07)

- First version whose documented install commands use PyPI: `uvx open-security-agent@0.5.1` and `pip install open-security-agent==0.5.1`.
- Package metadata names the author and links the project site, repository and changelog.
- Removed one documented command that still ran the default branch.

## 0.5.0 (2026-12-06)

### Fixed

- `retest` no longer reports a still-present finding as `review-ready` when the export uses absolute, Windows-style or non-ASCII paths. Finding IDs never depend on the position of an entry in the export.
- Scoped commands work on Windows and refuse symbolic links, junctions, device names and alternate data streams. Output is UTF-8 through a pipe. Text files check out with LF so catalog hashes match on every platform.
- SARIF tool, rule and level, and the AppArmor annotation suffix, are echoed only as short identifiers.
- Scanner exports reject repeated JSON keys. Every file read is bounded. The installer refuses to write through a junction.
- A directory `crypto-inventory` reads up to 5,000 files instead of stopping at 250, reports `complete`, and warns when truncated. YAML and binary inputs get a clear message.

### Added

- Post-quantum readiness as a baseline of every review: a review area in every coverage ledger and assessment plan, role briefs and rules that treat classical-only key exchange for long-lived data as a finding.
- `crypto-inventory` for files and directories, CycloneDX 1.7 CBOM export, inventory comparison, and TLS and SSH handshake evidence.
- Knowledge: 62 notes rewritten, 17 notes added, 122 notes indexed. Every note maps to OWASP Top 10:2025, ASVS 5.0 and MITRE ATT&CK, with a generated [coverage page](docs/standards-coverage.md).
- [Case studies](docs/case-studies/README.md) on Kubernetes Goat, OWASP Juice Shop and the Google microservices demo.
- CI on Linux and Windows, CodeQL, Dependabot with a cooldown, actions pinned by commit, and a release workflow that attests build provenance.

### Changed

- Documented install commands use the tagged release.
- Roles are named by colour: Red, Blue, Yellow, Purple, Orange, Green, White and Teal.
