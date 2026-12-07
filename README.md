![Open Security Agent, with Claude, Codex, Antigravity, Grok, DeepSeek and more](assets/cover.jpg)

# Open Security Agent

**An AI-powered cybersecurity toolkit for pentest-oriented review, defense, and remediation.** Give your coding agent a scoped change. The team traces risk in code, cloud reports, and configuration, challenges findings against evidence, and retests approved fixes.

[Project site](https://opensec.bernardoiannini.com/) · [Install as a plugin](#install-as-a-plugin) · [Getting started](docs/getting-started.md) · [Security roadmap](docs/security-roadmap.md) · [Adaptive checklists](docs/adaptive-checklists.md) · [Agent setup](docs/clients.md) · [Coverage and validation](docs/validation.md)

## Install as a plugin

### Option 1 — Paste one prompt into your AI coding agent (easiest)

Open **your project** in **Antigravity, Claude Code, Codex, Cursor, Windsurf, GitHub Copilot, Gemini CLI, OpenCode, or DeepSeek** and paste this prompt:

> Install the Open Security Agent plugin from `https://github.com/iannini25/open-security-agent` into this project. Run `uvx open-security-agent@0.9.0 install --client all --project .` (or clone the repo and run `python3 -m open_security_agent install --client all --project <this-project>` if `uvx` is unavailable). Once installed, activate the `cybersec-discovery` skill, fingerprint this repository's stack, map trust boundaries and STRIDE threats, and lead an evidence-based Red Team review of our highest-risk controls.

### Option 2 — Direct 1-command plugin install per agent

| Coding Agent | Native / CLI Plugin Install |
| --- | --- |
| **Install all supported layouts** | `uvx open-security-agent@0.9.0 install --client all --project .` |
| **Claude Code** | `/plugin marketplace add iannini25/open-security-agent` then `/plugin install open-security-agent@open-security-agent` |
| **Antigravity** | `git clone --branch v0.9.0 --depth 1 https://github.com/iannini25/open-security-agent.git ~/.gemini/config/plugins/open-security-agent` (or `--client antigravity`) |
| **Gemini CLI** | `gemini extensions install https://github.com/iannini25/open-security-agent` |
| **Codex** | `uvx open-security-agent@0.9.0 install --client codex --project .` |
| **Cursor** | `uvx open-security-agent@0.9.0 install --client cursor --project .` |
| **Windsurf** | `uvx open-security-agent@0.9.0 install --client windsurf --project .` |
| **GitHub Copilot** | `uvx open-security-agent@0.9.0 install --client copilot --project .` |
| **OpenCode / DeepSeek** | `uvx open-security-agent@0.9.0 install --client opencode --project .` (or `--client deepseek`) |

These commands install version 0.9.0 from [PyPI](https://pypi.org/project/open-security-agent/), not the head of the default branch. With pip: `pip install open-security-agent==0.9.0`. Each [release](https://github.com/iannini25/open-security-agent/releases) carries the built wheel and source archive with a build provenance attestation you can check with `gh attestation verify <file> --repo iannini25/open-security-agent`.

The installer writes skills, native agent definitions, and client rules safely without overwriting modified local files (pass `--force` only if you want to update an existing installation). See the full [Agent setup guide](docs/clients.md).

## Meet the team

The mascots represent eight roles your coding agent can use during a review.

<table>
<tr>
<td width="25%" valign="top"><img src="assets/mascots/red.jpg" width="96" alt="Red mascot"><br><strong>Red</strong><br><a href="agents/red.md">Red Team</a><br>Challenges trust boundaries and follows evidence to the enforcement point.</td>
<td width="25%" valign="top"><img src="assets/mascots/blue.jpg" width="96" alt="Blue mascot"><br><strong>Blue</strong><br><a href="agents/blue.md">Blue Team</a><br>Defines detections, expected signals and response handoffs.</td>
<td width="25%" valign="top"><img src="assets/mascots/yellow.jpg" width="96" alt="Yellow mascot"><br><strong>Yellow</strong><br><a href="agents/yellow.md">Yellow Team</a><br>Designs security controls and records trade-offs.</td>
<td width="25%" valign="top"><img src="assets/mascots/purple.jpg" width="96" alt="Purple mascot"><br><strong>Purple</strong><br><a href="agents/purple.md">Purple Team</a><br>Retests fixes and checks that detections cover the finding.</td>
</tr>
</table>

<table>
<tr>
<td width="25%" valign="top"><img src="assets/mascots/orange.jpg" width="96" alt="Orange mascot"><br><strong>Orange</strong><br><a href="agents/orange.md">Orange Team</a><br>Turns a validated risk into developer guidance.</td>
<td width="25%" valign="top"><img src="assets/mascots/green.jpg" width="96" alt="Green mascot"><br><strong>Green</strong><br><a href="agents/green.md">Green Team</a><br>Plans deployment checks, monitoring and rollback.</td>
<td width="25%" valign="top"><img src="assets/mascots/review.jpg" width="96" alt="White mascot"><br><strong>White</strong><br><a href="agents/security-review.md">Security Review</a><br>Reopens the evidence and checks competing explanations.</td>
<td width="25%" valign="top"><img src="assets/mascots/builder.jpg" width="96" alt="Teal mascot"><br><strong>Teal</strong><br><a href="agents/security-builder.md">Security Builder</a><br>Implements approved fixes and covers them with regression tests.</td>
</tr>
</table>

## Final security report

Generate the handoff in Markdown or JSON. It lists reviewed areas, missing evidence and next actions. Supply a before/after Kubernetes workload pair to include the executed retest. [Sample report](examples/final-report.md) · [Commands](docs/security-handoff.md) · [Comparative review](docs/comparative-review.md)

## Review coverage

Run `python3 -m open_security_agent coverage` to see built-in checks, supported report imports, and review areas. A scoped coverage ledger makes pending, omitted and out-of-scope areas visible. Coverage describes the reviewed revision and available evidence. An empty findings list says nothing about omitted work. See the [coverage guide](docs/defensive-coverage.md).

## Start with a scoped assessment

Choose **black-box**, **gray-box**, or **white-box** according to the artifacts available. Red leads the review, Security Review challenges the evidence, and Purple retests the same property after a fix. Run the sample inventory to see the plan and its citations.

```bash
python -m open_security_agent discover --scope . --emit-inventory
python -m open_security_agent route-audit --scope .
python -m open_security_agent taint-slice --scope .
python -m open_security_agent validate-findings findings.json --scope .
python -m open_security_agent skill-audit --scope skills
```

`discover` fingerprints stacks, HTTP/RPC/CLI entry points, sensitive sinks, and a Hypothesis Task Tree offline; `validate-findings` enforces explicit authorization, source-to-sink reachability, adversarial `disproof_attempt`, and no severity on `needs-validation` items; `route-audit` extracts the route table (Python via `ast`; Express, NestJS and Next.js structurally) and reports mutating or object-scoped routes whose same-resource siblings are guarded and which are not — the broken-access-control class a flat scan misses; `taint-slice` follows request fields, route parameters and MCP-tool arguments through assignments and repository functions to SQL, shell, `eval`, deserialization, HTTP, file and template sinks, and marks a flow sanitized only when the sanitizer neutralises that sink ([benchmark](docs/case-studies/static-access-control-and-taint.md)); `skill-audit` statically inspects `SKILL.md`, `*.mdc`, and MCP/plugin bundles before installation. The planner links declared surfaces to control objectives and verified local catalog excerpts across 144 indexed notes. Use `verify-assessment` to check that evidence references resolve before independent review. [Mode and inventory guide](docs/assessment-modes.md) · [Upstream research](docs/upstream-research.md)

## Retrieve cited context

Use `retrieve` for an English security question. The CLI and MCP tool `retrieve_context` return a bounded, hash-verified section with its article, heading and line. They distinguish exact keyword coverage, partial coverage, and no match.

```bash
python -m open_security_agent retrieve "How should we reconcile Wazuh and Suricata alert evidence?" --domain detection
```

Use the result as reference material during review. Questions with insufficient topical overlap return no notes. [SOC and source review](docs/soc-source-review.md)

## Cryptographic inventory and post-quantum readiness

Inventory cryptographic algorithm names across a single file or an entire scoped repository, check runtime version floors (Go 1.24+, OpenSSL 3.5+, OpenSSH 10.0+, JDK 24+, and `liboqs` prototyping flags), export or triage **CycloneDX 1.7 CBOM** JSON, diff releases for PQC progress/regressions, and normalize **TLS/SSH handshake transcripts** and **X.509 PEM certificates** (including NIST FIPS 203/204/205 OIDs and NIST IR 8547 2030/2035 validity horizons). None of these commands ever echo raw source lines, hostnames, IPs, or certificate subjects.

```bash
python3 -m open_security_agent crypto-inventory service-config.txt --scope examples/crypto
python3 -m open_security_agent crypto-inventory --scope examples/crypto --format cbom
python3 -m open_security_agent pqc-plan examples/crypto
python3 -m open_security_agent handshake-evidence openssl-sclient tls-handshake.txt --scope examples/crypto
python3 -m open_security_agent retrieve "How do we plan a post-quantum migration?" --domain cryptography
```

Use `pqc-plan <repo> [--handshake ...] [--x509 ...]` to generate a five-wave NIST IR 8547 / UK NCSC / CNSA 2.0 migration roadmap, `compare-crypto-inventory <before.json> <after.json> --scope <dir>` in CI to catch newly introduced quantum-vulnerable, classically weak, or pre-standard algorithms, `cbom-triage <cbom.json> --scope <dir>` for external CycloneDX CBOMs, and `x509-evidence <cert.pem> --scope <dir>` to check certificate chains. Post-quantum readiness is a baseline area in every coverage ledger and assessment plan, and the role briefs treat classical-only key exchange for long-lived data as a finding. Confirm each candidate at its call site, then follow the [post-quantum migration](knowledge/cryptography/post-quantum-migration.md), [PQC side-channel pitfalls](knowledge/cryptography/pqc-side-channels-implementation.md), [PQC tokens and composite PKI](knowledge/cryptography/pqc-tokens-jose-cose-pki.md), and [cryptographic inventory](knowledge/cryptography/crypto-agility-inventory.md) notes.

## Standards coverage and real-use studies

Every note declares the OWASP Top 10:2025 categories, OWASP ASVS 5.0 chapters and MITRE ATT&CK techniques it helps review. The generated [standards coverage](docs/standards-coverage.md) page lists the notes per category and shows the categories with no note yet.

The [case studies](docs/case-studies/README.md) record the toolkit run against three public projects that are deliberately vulnerable or official demos: Kubernetes Goat, OWASP Juice Shop and the Google microservices demo. They give the exact commands, the pinned commits, the counts, the confirmed and false-positive tallies, and what the tool missed.

## Review a whole directory of Kubernetes manifests

```bash
pip install "open-security-agent[yaml]"
open-security-agent review-manifests --scope ./deploy
```

One run reviews every workload and every RBAC, Service, Secret and NetworkPolicy object under the directory, in JSON or multi-document YAML. The report gives counts per rule, the objects with rows to review, the kinds it does not cover and the templates it skipped. Helm and Go templates are not rendered.

`crypto-inventory --production-only` skips tests, documentation, translations, lockfiles and built output, and adds misuse signals: weak RSA key sizes, disabled TLS verification, the JWT `none` algorithm, mixed JWT algorithm families, undersized RSA public keys and private key blocks.

## Scanner evidence and incident replay

Summarize existing Wazuh, Suricata, and OCSF alerts without exposing private event fields, correlate multi-source incidents into 15-minute cases (`soc-correlate`), validate Sigma rules against `S01`–`S06` (`sigma-check`), and verify hash-chained response approval ledgers (`verify-workflow`). [Local telemetry guide](docs/telemetry-evidence.md)

Import an existing Checkov, Gitleaks, OSV-Scanner, Trivy, Nuclei (JSON or JSONL), or Kubescape export. The local CLI and MCP normalize it to traceable candidates. Review the evidence, record your authorized regression outcomes, and compare the reports before and after a fix.

```bash
python3 -m open_security_agent scan checkov checkov.json --scope examples/scanner-exports
python3 -m open_security_agent replay-demo
```

The incident demo replays fictional authorization events and reports repeated denials, a grant after revocation, and a telemetry gap. See the [defensive coverage map](docs/defensive-coverage.md). The [evidence contract](docs/finding-schema.md) explains JSON, SARIF, scoped input and the review handoff.

## Install and try

Run directly from GitHub with [uv](https://docs.astral.sh/uv/):

```bash
uvx open-security-agent@0.9.0 search "SQL injection"
```

The package on PyPI bundles its English catalog. The [publishing guide](docs/publish-pypi.md) describes how a release is published.

## Automated policy retest

Run the before and after declarations through the same rules. The report includes input hashes, pointers, and the observed transition for each declaration.

```bash
python3 -m open_security_agent review examples/before/pod.json --profile linux-policy
python3 -m open_security_agent retest-manifests before/pod.json after/pod.json --scope examples
```

The Linux policy profile has 16 rule IDs and checks supported Kubernetes workload manifests as data. The pinned [Kubernetes benchmark](docs/validation.md#kubernetes-policy-benchmark) measures precision and recall at Pod level. A local Gitleaks scan is available for an explicitly selected file. See [scanner setup and output](docs/finding-schema.md#run-gitleaks-locally).

## Try it in a minute

Open a terminal in this folder. The core uses Python 3.11+ and SQLite with FTS5. The searchable index is included. No account or model key is required to try it.

```bash
python3 -m open_security_agent demo
python3 -m open_security_agent aws-findings examples/aws-findings.json
```

The demo reviews two local versions of an invoice worker. The first requests privileged mode and allows privilege escalation. The second disables both. The output identifies the same two declarations on both sides of the change.

![Manifest retest for invoice-worker. Both privileged mode and privilege escalation changed from true to false.](assets/retest.png)

To use an agent, open this checkout in your client and paste:

> Read AGENTS.md and use Open Security Agent Red Team to review examples/before/pod.json. Give each finding a file or JSON pointer. Have Security Review challenge it, then use examples/after/pod.json to verify which properties changed. Report what still needs runtime evidence.

## How a review moves

![Review workflow from scope to independent verification, approved fix and retest](assets/review-flow.png)

```mermaid
flowchart TD
    D["Phase 0: Discovery & Stack Fingerprinting (Red + cybersec-discovery)"] --> T["Phase 1-2: Trust Boundaries, STRIDE & Adaptive Checklists"]
    T --> R["Phase 3: Multi-Layer Trace & Verification (Red)"]
    R --> V["Security Review challenges the evidence"]
    V -->|"Evidence missing / deeper trace"| R
    V -->|"Supported"| B["Blue Team designs a detection"]
    V -->|"Supported"| Y["Yellow Team designs a systemic control"]
    Y --> F["Security Builder implements the fix + tests"]
    Y --> O["Orange writes developer guidance"]
    B --> G["Green prepares the rollout"]
    B --> P["Purple independently retests & verifies coverage"]
    F --> P
    P --> H["Red delivers prioritized findings and remaining gaps"]
```

Red leads the review—starting with Phase 0 discovery (`skills/cybersec-discovery`) and the [stack-adaptive checklists](docs/adaptive-checklists.md) so the assessment adapts automatically to any codebase, from a single-service app to a distributed platform. Use only the roles a change needs. For a one-file configuration fix, Red, Security Review and a retest may be enough. Each role has a [short operating brief](agents/). On hosts with native delegation, the reviewer can work in its own context. In a single session, identify a second pass as a self-review.

## Install from source

With [uv](https://docs.astral.sh/uv/), install and run the CLI in one command from the repository:

```sh
uvx open-security-agent@0.9.0 demo
```

## The layers

| Layer | What ships | What you get |
| --- | --- | --- |
| [Knowledge](knowledge/) | 118 technical notes in English across web, APIs, identity, data, cloud, containers, cryptography, AI/LLM, supply chain, detection and other domains | A searchable section, file hash, CWE mappings and primary sources |
| [Architecture](architecture/) | Seven original guides and decisions, including the adaptive end-to-end assessment workflow | Worked cases for discovery-to-retest workflow, tenant jobs, policy adapters, approval independence, tool permissions and monitoring |
| [Skills](skills/) | Eight portable specialties (starting with Phase 0 discovery) plus a project entry point | Fingerprint any software stack and load the review methods relevant to the change |
| [Agents](agents/) | Red, Blue, Yellow, Purple, Orange, Green, Security Review and Security Builder | Scoped handoffs from evidence to change ownership |
| [Tools](tools/) | Local manifest review, SARIF triage, AWS finding import, browser form inspection and checkpoints | Structured evidence you can inspect or compare |
| [Integrations](integrations/) | Native plugin manifests (`plugin.json`, `.claude-plugin/`, `.cursor-plugin/`, `gemini-extension.json`), universal `install` CLI, native role definitions, and optional read-only MCP | One cybersecurity plugin installed across Claude Code, Antigravity, Codex, Cursor, Windsurf, Copilot, Gemini CLI, OpenCode, and DeepSeek |

## How evidence is produced

```mermaid
flowchart LR
    A["Scoped artifact"] --> Q{"Input type"}
    Q -->|"Manifest"| M["Check declarations"]
    Q -->|"SARIF"| S["Index reported locations"]
    Q -->|"HTML"| D["Inspect form declarations"]
    Q -->|"AWS report"| W["Review access findings"]
    M --> E["Evidence for review"]
    S --> E
    D --> E
    W --> E
    K["Local notes and sources"] --> E
```

- **Browse the knowledge base.** Run `python3 -m open_security_agent list` to see article IDs, domains and paths. Try `python3 -m open_security_agent search "Kubernetes RBAC" --domain containers`. A miss returns an empty list. Use short English keywords or the technical terms in the notes.
- **Review a manifest.** Run `python3 -m open_security_agent review examples/before/pod.json`. Each observation carries a JSON pointer, a stable ID, its state and the hash of the input. An omitted field stays unresolved. [Review semantics](docs/evidence.md)
- **Bring existing scanner output.** Run `python3 -m open_security_agent sarif examples/results.sarif`. Use the SARIF pointer to reopen the original result. A scanner result enters the queue for human or agent review. [SARIF profile](docs/evidence.md)
- **Review cloud evidence.** Run `python3 -m open_security_agent aws-findings examples/aws-findings.json`. The synthetic export shows an active and an archived IAM Access Analyzer finding. [Tool catalog](docs/tool-catalog.md)
- **Inspect a browser form.** Open `tools/browser.html` through the local server in the guide and select an HTML snapshot. The page runs the analysis locally. The optional Playwright CLI can also read one development page on loopback and inspect its static HTML. [Browser guide](docs/browser.md)
- **Connect an agent.** The MCP server lists individual articles as resources and offers domain listing and ranked search. The CLI works independently. [Client guide](docs/clients.md)

## What was measured

The offline inventory was also evaluated on 482 labeled Java cryptography cases from OWASP. Cipher recall was 100% with 27 false positives. Hash recall was 68.99% with zero false positives. [Method, missed cases and reproduction](docs/validation.md#independent-java-cryptography-cases)

The included retrieval benchmark places the expected document first on 72 of 72 positive keyword queries across web, APIs, identity, data, cloud, cryptography, AI/LLM, supply chain, and architecture domains. All three deliberately unrelated queries returned empty. Run `python3 evaluation/benchmark.py` to measure the same workload on your machine. [Cases and timings](evaluation/results.json)

For contributions, start with one control, one example with evidence and one example where the control should stay quiet. [Contributing](CONTRIBUTING.md) · [Security reports](SECURITY.md) · [Apache 2.0](LICENSE) · [Attribution](NOTICE)
