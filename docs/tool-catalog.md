# Tool and evidence catalog

Use one tool per question, then capture the artifact alongside the source revision or collection time. The built-in commands process local inputs. If a team uses an external product, keep its permissions and collection workflow under that team's control.

| Layer | Local input | Built-in entry | Optional upstream reference |
| --- | --- | --- | --- |
| Application review | Source diff or scanner finding | `sarif` for an existing report | [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) |
| Infrastructure | Kubernetes JSON declaration | `review` and `compare` | [Kubernetes PSS](https://kubernetes.io/docs/concepts/security/pod-security-standards/) |
| Cloud permissions | External-access findings JSON | `aws-findings` | [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html) |
| Cloud posture | Export from the team's posture review | Manual review and evidence ledger | [Prowler](https://github.com/prowler-cloud/prowler) |
| Cloud inventory | Account, region, resource and ownership inventory | Manual scope reconciliation | [AWS Config](https://docs.aws.amazon.com/config/latest/developerguide/WhatIsConfig.html) |
| Form review | Local HTML snapshot | [Browser tool](browser.md) | [HTML form behavior](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/form) |
| Detection and rollout | Approved sample events, baseline and rollback criteria | [Blue](../agents/blue.md) and [Green](../agents/green.md) briefs | [Detection contract](../knowledge/detection/detection-contract.md) |
| Cryptography & PQC | Scoped source file/directory, CycloneDX CBOM JSON, TLS/SSH transcript, or X.509 PEM bundle | `crypto-inventory`, `compare-crypto-inventory`, `cbom-triage`, `handshake-evidence`, `x509-evidence` | [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) · [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) |

See the [AWS evidence guide](../knowledge/cloud/aws-evidence.md) for the importer’s scope and output fields.
