# Research and provenance · 2026-12-04

The prior CyberSec project supplied 62 original, source-linked synthesis articles, the Oracle Listener note and seven specialty skills. The catalog keeps these notes addressable individually. Historical KEV and CWE tables are outside this edition's index so a query about a specific control cannot accidentally return a block of inventory rows. Check a current vendor advisory before using the notes to make a version-specific decision.

## Repository study

For all thirteen projects, the research pass retrieved the project README and enumerated the repository tree. A second pass consulted a selected architecture, reporting, evidence, licensing or contributor file in each. The [inventory](repository-inventory.json) records the examined revision and additional file. These are design comparisons. The projects were not run head-to-head or audited line by line. Open Security Agent does not vendor their runtimes.

| Reference | Design question examined | Open Security Agent decision |
| --- | --- | --- |
| [0xSteph/pentest-ai-agents](https://github.com/0xSteph/pentest-ai-agents) | How does the reader pick the right specialist? | Give each role a trigger, a deliverable and a handoff. |
| [GH05TCREW/pentestagent](https://github.com/GH05TCREW/pentestagent) | What setup does a framework ask of first-time users? | Keep the two-command demonstration available without a provider account. |
| [elder-plinius/G0DM0D3](https://github.com/elder-plinius/G0DM0D3) | What does untrusted model-facing text imply for tool authority? | Treat input text as evidence. The MCP interface only searches and reads the shipped corpus. |
| [GreyDGL/PentestGPT](https://github.com/GreyDGL/PentestGPT) | How can an assessment preserve state across stages? | Use stable observation IDs and explicit before/after artifacts. |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | How can a second reviewer challenge a plausible candidate? | Preserve counterevidence and return supported, contradicted or unresolved. |
| [usestrix/strix](https://github.com/usestrix/strix) | When is a candidate ready to close? | Require evidence of the same property at the new revision. |
| [captn3m0/security-engineering-ebook](https://github.com/captn3m0/security-engineering-ebook) | How should readers reach the author's material? | Link the official book site. Publish original engineering cases. |
| [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) | How does a reporting layer keep findings usable? | Output small, structured records with a locator back to the input. |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | How are many specialist instructions packaged? | Put specialty instructions and their own references together. |
| [elementalsouls/Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) | How is confidence communicated across layers? | Identify what the artifact supports and what requires operational evidence. |
| [blacklanternsecurity/red-run](https://github.com/blacklanternsecurity/red-run) | How do role and platform layers fit together? | Keep human-readable roles in the repo and thin host adapters. The consulted README marks the project archived. |
| [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) | How can sensitive evidence be kept out of reports? | Add explicit tests against accidental disclosure of field and environment values. |
| [failsafe-security/artex](https://github.com/failsafe-security/artex) | How is evidence storage separated from presentation? | Preserve raw input privately and expose a bounded summary with its digest. |

Earlier design references for the carried-forward skills include [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), [superpowers](https://github.com/obra/superpowers), [mattpocock/skills](https://github.com/mattpocock/skills) and [vibe-coding-toolkit](https://github.com/soumatheusgomes/vibe-coding-toolkit).

## Supplied architecture reading

The three supplied archives contained 99 Markdown files, including 87 chapter notes and 12 routing, glossary, pattern or quick-reference files. Each file was decoded and inventoried. The three packages identify their material as personal-use synthesis. This repository records filenames and digests for provenance and publishes original examples. [Input inventory](input-inventory.json)

| Reading | Themes used | Original application |
| --- | --- | --- |
| Ross Anderson, Security Engineering | Trust, incentives, policy enforcement, failure and assurance | [Independent approval](../architecture/assurance.md) |
| Robert C. Martin, Clean Architecture | Dependency direction and policy boundaries | [One policy across adapters](../architecture/policy-adapters.md) |
| Mark Richards and Neal Ford, Fundamentals of Software Architecture | Fitness checks, coupling and decision trade-offs | [Telemetry budgets](../architecture/telemetry-budget.md) and [decision template](../architecture/decision-template.md) |

[Anderson's official book page](https://www.cl.cam.ac.uk/archive/rja14/book.html) · [OWASP ASVS](https://asvs.owasp.org/) · [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final)

## Tool landscape and AWS evidence

SecurityHub exposed 24 category labels and 6,034 listings when consulted. The pass mapped its complete visible taxonomy and sampled the tools view. Individual review of 6,034 entries and tests of external tools were outside this pass. We carried forward the distinction between architecture, cloud, software development, product security, reporting and detection as an input-to-owner workflow.

The AWS Arsenal repository was inventoried at tree `8a0d26757ddbdfbfaf8cdb171347fb5fade9dfdb`. Its main catalog, legacy list, AMI packaging and catalog generator were considered as source material. The new AWS adapter uses a documented AWS export format and synthetic fixture. A cloud collector can handle account access separately and hand the team a local export. See [tool catalog](tool-catalog.md) for the evidence carried at each layer.

[SecurityHub](https://s.ahawk.dev/tools) · [My Arsenal of AWS Security Tools](https://github.com/toniblyx/my-arsenal-of-aws-security-tools)

## Context-aware PR review

Anthropic's Claude Code Security Review uses PR diffs and a separate false-positive filtering stage. Its README explicitly restricts its use to trusted PRs because it is not hardened against prompt injection. This repository adopts the separation of candidate intake, independent review and retest. The evidence importer uses structured allowlisted fields, imposes local input scope, and does not send untrusted report prose to a model. Model review and scoped file access remain separate security boundaries.

[Claude Code Security Review](https://github.com/anthropics/claude-code-security-review)
