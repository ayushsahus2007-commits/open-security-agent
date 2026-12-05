# Repository review

Baseline `d5a8f3a8588855c81eff2f8b19166fabe8af428c` contains 278 tracked files. A file-by-file structural pass checked readability, Python and JavaScript syntax, JSON, YAML, TOML, SVG, image signatures, and SQLite integrity. The behavior review focused on role handoffs, installer write boundaries, scoped input and MCP, evidence state transitions, workflow permissions, and the Pages site.

| Area | Review and outcome |
| --- | --- |
| Canonical agents and client copies | All eight roles and the 16 Codex and Claude copies use the same evidence, scope, and handoff rules. The existing parity test checks their bodies against the canonical briefs. |
| Plugin installer and package | A forced file install previously wrote through hard links. It now replaces the directory entry and rejects non-regular destinations. Directory upgrades stage their inputs before replacing existing material. Aligned the Python and plugin version metadata so the publishing workflow can validate the release number. The package smoke test exercises installation and the bundled catalog. |
| CLI, MCP, and knowledge | Phase 0 uses a bounded inventory. Mode limits and hash-verified context are shared by CLI and MCP. The 98 indexed notes are checked for file-hash parity and the retrieval fixtures cover the new articles. Converted the benchmark results to UTF-8 for predictable downstream loading. |
| Check and evidence workflows | CI exercises both MCP SDK lines, upstream Kubernetes fixtures, offline Gitleaks, and the assessment plan. Git checkout credentials are disabled. The report action treats its two positional arguments as data. |
| PyPI and Pages workflows | Build verifies the installed wheel. PyPI release authority remains separate from build. Pages deployment rights apply to the publish job on the canonical repository and branch. |
| Site, diagrams, and assets | The Pages site explains the evidence differences among the three modes. Browser tests cover responsive viewports, reduced motion, image loads, and clipboard behavior. |

The [mode guide](assessment-modes.md) applies Cloudflare's separation of inventory, review, independent verification, and reporting. Strix and Shannon are references for keeping scope and verification stages visible. This review has no comparable efficacy measurement against those projects.

[Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill) · [Strix](https://github.com/usestrix/strix) · [Shannon](https://github.com/KeygraphHQ/shannon) · [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)

## Remaining evidence

The inventory records owner-declared surfaces and cannot establish that the system has no other interfaces. Production policy, completeness, deployment status, and future abuse require evidence beyond the review packet. Native model sessions and every host-specific installation route were outside the structural pass.
