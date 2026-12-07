# Validation

## What is measured

| Surface | Reproduction |
| --- | --- |
| English knowledge | `python tools/verify_release.py` verifies links, 125 document hashes, and 75 labeled keyword queries. Tests check first results and CWE mappings across OWASP ASVS 5.0 and CWE Top 25 domains. |
| Assessment planner | CLI and MCP use the same implementation. Tests cover all area mappings, mode restrictions, missing inputs, and stale catalog detection. |
| Assessment evidence | The CLI and MCP check exact document digests and JSON pointers. Tests cover valid references, missing documents, missing pointers, duplicate keys in artifacts, and omission of private values. |
| Cited retrieval | Thirteen English cases verify exact and partial results, citation locators, domain restrictions, and abstention on irrelevant or underspecified input. A tampered source cannot be returned. |
| SOC telemetry | Tests cover both source formats, the digest and line trail, timestamp conversion, non-alert counts, field minimization, and scoped file access. |
| MCP stdio | CI runs the same resource and tool round-trip against SDK 1.29.0 and SDK 2.3.0. |
| Manifest retest | `python -m open_security_agent retest-manifests before/pod.json after/pod.json --scope examples` applies the 16-rule Linux policy profile to both inputs. The tests verify before/after hashes, matched observations, namespace or identity mismatches, scoped file reads, and data minimization. |
| Gitleaks | CI runs the actual 8.30.0 binary on an inert fixture with a synthetic secret and on its clean counterpart. The test checks the redacted, normalized output and the evidence hash. |
| Report normalization | `python evaluation/evidence_benchmark.py` covers duplicate handling and source traceability on synthetic scanner outputs. |
| Retrieval latency | `python evaluation/benchmark.py` repeats the labeled queries against warm local SQLite. [Results](../evaluation/results.json) |
| Packaging | The [release workflow](../.github/workflows/publish-pypi.yml) checks the wheel and source distribution and runs the installed CLI outside the checkout. |

## Kubernetes policy benchmark

The [upstream Pod Security Admission suite](https://github.com/kubernetes/pod-security-admission/tree/10e6c1c6e18a2981bab6b401583650caf6b10164/test/testdata/restricted/v1.35) supplies pass/fail labels. A Pod is flagged when at least one rule returns `review`. The runner reads the pinned Git objects, normalizes fixture names, and skips the Windows-only case. It reads manifests without applying them to a cluster. The evaluation uses 98 supported fixtures and one unsupported fixture.

| Profile | True positives | False positives | True negatives | False negatives | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy | 11 | 0 | 22 | 65 | 100% | 14.47% |
| Linux policy | 76 | 0 | 22 | 0 | 100% | 100% |

The Linux policy profile implements the Restricted checks that apply to Linux Pods, including AppArmor profiles and annotations, SELinux options, the safe sysctl set, and probe and lifecycle host overrides. Earlier releases missed those four checks and flagged one multi-source volume; the per-rule history is in Git. The same code also classifies every supported fixture in the upstream Restricted v1.31, v1.32 and v1.34 suites correctly; run the benchmark with `--suite` to reproduce. A perfect score on a public suite is a regression floor, not a claim of complete coverage. The corpus measures policy labels on Kubernetes upstream test fixtures. Results do not measure production vulnerability detection, exploitability, or performance against other products. See the [per-fixture results](../evaluation/kubernetes-results.json).

```bash
git clone --depth 1 --branch v0.35.0 https://github.com/kubernetes/pod-security-admission.git /tmp/osa-kubernetes-fixtures
python -m pip install PyYAML==6.0.3
python evaluation/kubernetes_benchmark.py /tmp/osa-kubernetes-fixtures --check evaluation/kubernetes-results.json
```

## Evidence limits

A `corrected-declaration` transition means the same built-in rule observed a policy issue before and a passing declaration after. Workload behavior, effective deployment policy, reachability, and third-party scanner findings require their own evidence. Run authorized functional regressions in the owning application's test environment and attach results through the evidence workflow.

Canonical article IDs, catalog domains, filenames, skill names, and help text use English. Historical domain filters and MCP resource identifiers are accepted as aliases. The local installer writes the new English skill directories. Upgrades can leave older skill directories in place for manual review. The catalog checks language metadata, links, and digest parity. Editorial review can continue as domain guidance evolves.
