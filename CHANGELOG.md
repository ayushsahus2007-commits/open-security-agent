# Changelog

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
