# Finding evidence contract

## Collect and normalize

Use a previously generated JSON report from Checkov, Gitleaks, or OSV-Scanner. Place it in a private evidence folder. Use the same scanner version, profile, and review scope for before and after exports.

```sh
python3 -m open_security_agent scan checkov checkov.json --scope examples/scanner-exports
python3 -m open_security_agent scan gitleaks gitleaks.json --scope examples/scanner-exports --format sarif
python3 -m open_security_agent replay-demo
```

`scan` reads data. It does not call a scanner, open a source file named by the report, or access a target. The scoped reader accepts a regular file inside the supplied directory on POSIX. It rejects symbolic links below that root, special files, absolute report paths and upward traversal. Root and parent directory trust remain the caller's responsibility. The input limit is 8 MiB per document.

Each finding contains an ID, scanner and rule, optional relative location, optional package component, an `unresolved` state, and one or more evidence references. An evidence reference consists of an RFC 6901 JSON pointer and SHA-256 of the unmodified export. The ID is deterministic for a source location, rule, and component. Duplicate observations for that identity preserve all input pointers. Missing locations use report position to avoid merging unrelated observations. A line move can produce a new ID. Cross-scanner findings remain separate until a reviewer establishes that they refer to the same property.

Normalized output intentionally omits raw matches, token values, messages, snippets, and source contents. Identifier fields can still disclose internal paths or package names. Keep original reports and any sensitive normalized output private.

## Run Gitleaks locally

Install [Gitleaks 8.30.0](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.0) and supply its absolute executable path. Select one POSIX-scoped text file up to 256 KiB.

```bash
open-security-agent scan-secrets config/settings.env --scope "$PWD" --gitleaks /usr/local/bin/gitleaks
```

Gitleaks receives the bounded input on stdin. The wrapper uses a fresh working directory, a cleared environment, and a deadline. It keeps only rule ID, relative file path, and line. The result carries the input hash and a projected JSON export whose hash is referenced by the normalized report. Use `--format sarif` to emit only SARIF. Findings remain `unresolved` until reviewed. Checkov and OSV-Scanner use report import.

## Verify and retest

1. Use `verify` with the normalized report and the original JSON. It regenerates the normalized report and checks exact equality. A successful hash check validates provenance and reproducibility from the supplied bytes.
2. Have a reviewer confirm the relevant local call path, configuration and control requirements. Record missing scope or runtime evidence. Keep those findings unresolved.
3. In the ordinary project test suite, write a regression test for the intended defensive property using synthetic inputs. Record the test identifier, build or commit, and observed before/after results. Apply an approved fix and rerun the same test.
4. Use `compare-findings` or MCP `compare` to see which candidates appeared or disappeared. Use `retest` to record a reviewer-supplied fail/pass pair. The `review-ready` state signals that the reviewer can inspect closure. This tool cannot validate the supplied test outcome, prove reachability, or assert that the target is secure.

```sh
open-security-agent verify normalized.json original.json --scope ./private-evidence
open-security-agent compare-findings before.json after.json --scope ./private-evidence
open-security-agent retest before.json after.json FINDING_ID --scope ./private-evidence --before-result fail --after-result pass
```

The MCP server accepts JSON strings for `scan`, `verify`, `compare`, and `retest`. None of those methods accepts filesystem paths, target URLs, or executable test instructions. In an installed environment with the mcp extra, run open-security-agent-mcp. From a source checkout, install the existing MCP requirements in an isolated environment, then run `python3 integrations/mcp_server.py` from the checkout. `scan` supports JSON and SARIF 2.1.0; verification, comparison and retest records are JSON.

## Use from CI

Use [.github/actions/normalize-evidence](../.github/actions/normalize-evidence/action.yml) after a trusted stage provides a report. The [PR workflow](../.github/workflows/evidence.yml) runs against checked-in synthetic examples with read-only repository permissions. Keep real scanner execution, secret handling and artifact retention under the owning team's workflow.

[Checkov](https://github.com/bridgecrewio/checkov) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [OSV-Scanner](https://github.com/google/osv-scanner) · [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)
