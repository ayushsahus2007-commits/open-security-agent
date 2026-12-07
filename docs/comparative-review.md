# Comparative review of the security toolkit

Baseline: `bf65896` (0.7.0). The comparison examines the public documentation of the 23 projects below. The observations describe documented capabilities. No common head-to-head trial was run. Earlier reviews of Cloudflare, Trail of Bits and other sources are recorded in [upstream research](upstream-research.md), [project research](research.md) and the [previous audit](security-review-2026-12.md).

| Project | Documented focus | Implication for this toolkit |
| --- | --- | --- |
| [CyberStrikeus/CyberStrike](https://github.com/CyberStrikeus/CyberStrike) | Browser-centered review harness | Deployment and browser tests require explicit environment evidence. |
| [samugit83/redamon](https://github.com/samugit83/redamon) | Graph of surface relationships and remediation PRs | Track which boundary and revision a proposed fix changes. |
| [Armur-Ai/Pentest-Swarm-AI](https://github.com/Armur-Ai/Pentest-Swarm-AI) | Independent verification oracles | Keep computed policy outcomes distinct from reviewer assertions. |
| [0xSteph/pentest-ai](https://github.com/0xSteph/pentest-ai) | Replayable proof packages | Bind evidence and retest inputs to exact hashes. |
| [xalgorix/xalgorix](https://github.com/xalgorix/xalgorix) | PDF and prioritized finding delivery | Pair a readable handoff with machine-readable output. |
| [Yeti-791/Tsec-Hackathon](https://github.com/Yeti-791/Tsec-Hackathon) | Competition entries and event rankings | Record the task, rules and dataset behind a score. |
| [Yeti-791/Awesome-Offensive-AI-Agentic-Landscape](https://github.com/Yeti-791/Awesome-Offensive-AI-Agentic-Landscape) | Index of systems and benchmarks | Use catalogs to discover primary references. |
| [chainreactors/cyber-harness](https://github.com/chainreactors/cyber-harness) | Single-binary agent harness | Track install footprint as a separate evaluation dimension. |
| [thomasunise/argus](https://github.com/thomasunise/argus) | Agentic security operations | Preserve the handoff from triage to incident owner. |
| [secureagentics/Adrian-OSS](https://github.com/secureagentics/Adrian-OSS) | Agent runtime controls | Test policy enforcement independently of model prose. |
| [Vigil-SOC/vigil](https://github.com/Vigil-SOC/vigil) | Run ledger and human decision points | Bind resumed workflows to evidence and current authority. |
| [RiccardoBiosas/awesome-MLSecOps](https://github.com/RiccardoBiosas/awesome-MLSecOps) | ML pipeline and artifact security references | Review model, dataset and build provenance independently. |
| [backbay-labs/clawdstrike](https://github.com/backbay-labs/clawdstrike) | Host guards, policies and detection | Separate preventive enforcement from retrospective analysis. |
| [mantvydasb/RedTeaming-Tactics-and-Techniques](https://github.com/mantvydasb/RedTeaming-Tactics-and-Techniques) | Documented technique studies | Translate control assumptions into observable defensive properties. |
| [skerkour/black-hat-rust](https://github.com/skerkour/black-hat-rust) | Applied Rust security material | Keep language-level expertise distinct from whole-system guarantees. |
| [0xsyr0/Awesome-Cybersecurity-Handbooks](https://github.com/0xsyr0/Awesome-Cybersecurity-Handbooks) | Personal assessment handbooks | Validate each inherited assumption against a primary source. |
| [evyatarmeged/Raccoon](https://github.com/evyatarmeged/Raccoon) | Reconnaissance and scanning | A supplied inventory needs an explicit completeness check. |
| [JoasASantos/OSCE3-Complete-Guide](https://github.com/JoasASantos/OSCE3-Complete-Guide) | Certification study guide | Distinguish training breadth from a tested product capability. |
| [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | Framework-mapped specialist skills | Track catalog breadth separately from retrieval relevance. |
| [The-Art-of-Hacking/h4cker](https://github.com/The-Art-of-Hacking/h4cker) | Security and DFIR resource library | Route by domain and retain provenance. |
| [open-quantum-safe/liboqs](https://github.com/open-quantum-safe/liboqs) | Experimental PQC library and algorithm comparisons | Keep prototype measurements separate from deployment approval. |
| [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | Agent orchestration and isolation | Require an independent boundary for side effects. |
| [langgenius/dify](https://github.com/langgenius/dify) | Workflow and RAG orchestration | Bind resumed workflow steps to immutable inputs and review freshness. |

## What changed

The CLI and MCP now build the same final handoff from a coverage ledger and its original JSON artifacts. The optional workload retest reruns fixed policy checks and identifies corrected, outstanding and unmatched declarations. The ledger hash and revision let a second reviewer repeat the work. [Example report](../examples/final-report.md)

The knowledge base adds workflow resumption and hybrid TLS measurement. Cited retrieval checks the current note hash on every read and reuses parsed sections for repeated queries. Partial matches now require a majority of the substantive query terms. The benchmark measures cited retrieval including disk reads alongside the existing keyword benchmark.

The composite evidence action now starts Python in isolated mode and imports its own package. A consumer checkout with a same-named Python module cannot shadow that entry point. A regression test covers this condition.

Windows scoped reads now refuse a file if the operating system cannot resolve its final handle path. The regression simulates that failure, and the Windows CI job exercises the native path.

## What the measurements establish

The TLS benchmark establishes the negotiated group and checks the server certificate on a private IPv4 loopback endpoint. It holds the ECDSA signing certificate and TLS version constant. Its elapsed time includes starting the client process. This isolates a key agreement change from a certificate migration. Run `python evaluation/tls_groups.py` with OpenSSL 3.5 on Linux to reproduce. The [recorded sample](../evaluation/tls-groups-results.json) has twenty measured connections per group. The median client sent 320 bytes using X25519 and 1,496 using X25519MLKEM768. Tail latency on production networks and cryptographic CPU time need separate experiments.

The [retrieval results](../evaluation/results.json) cover named questions, abstention and local timing. The [Kubernetes benchmark](validation.md) covers policy decisions on upstream fixtures. Neither measures vulnerability discovery across arbitrary applications.

## Remaining work in priority order

1. **Independent effectiveness benchmark.** Freeze a shared corpus with clean and flawed revisions, blind the labels, specify allowed inputs for each product and review disagreements independently. Publish true and false positives, misses, abstentions, coverage, cost and wall time per project and model. Record unsupported tasks separately.
2. **Deployment evidence.** Inventory completeness, negotiated policy on every client class, key protection in the provider and restored backups need deployment evidence. Include incompatible clients, data retention and service latency budgets in the rollout decision.
3. **Workflow recovery.** The report can be regenerated from fixed artifacts. Durable multi-user approval, revocation and crash-safe delivery across external clients require separate implementation and tests. Prioritize these before permitting state-changing integrations.
4. **Continuous coverage.** SOC products can collect events continuously and runtime guards can intercept actions. Review imported observations for sensor gaps, retention and policy revision. A dated snapshot cannot establish ongoing protection.

The toolkit is a fit for offline, evidence-based reviews inside a code repository. Dify offers broader workflow infrastructure, Vigil provides a continuous SOC workflow, and the specialist skill catalogs cover more subjects. Relative accuracy against Strix, Shannon and the other systems remains unmeasured.
