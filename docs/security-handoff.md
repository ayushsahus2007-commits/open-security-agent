# Finish a security review

Give Red the private coverage ledger, the exact JSON evidence files cited in it, and any pair of Kubernetes manifests to retest. The command writes the final handoff to standard output. Keep output with the review artifacts. The bundled example is safe to share.

```bash
python -m open_security_agent final-report coverage-ledger.json --scope examples \
  --artifact before/pod.json --retest-manifests before/pod.json after/pod.json \
  --format markdown > security-report.md
```

Use `--format json` for automation. An MCP client calls `final_report` with the ledger text, a list of original evidence documents, and optionally a pair of manifest texts. A terminal can pass up to eight `--artifact` arguments, each at most 512 KiB. Reformatting a document changes its SHA-256. The [sample output](../examples/final-report.md) is generated from the command above.

| Report entry | What the reviewer can conclude |
| --- | --- |
| Declared reviewed, references verified | All cited documents matched their hashes and every JSON pointer resolved. The control conclusion still needs a reviewer. |
| Declared reviewed, evidence gap | At least one reference was missing or invalid. The evidence trace identifies the specific ledger entry. |
| Pending, out of scope or absent | The area stays visible alongside its next action. The ledger holds the original scope decision at the reported pointer. |
| Executed manifest retest | The same policy ran on both named manifests. Corrected, unresolved, unmatched and still-flagged declarations have separate counts. The report records which input hashes the ledger cites. |

A ledger about one revision can be paired with unrelated manifests. Check the hashes and revision linkage before attributing corrections to that release. A passing static declaration cannot establish what ran in production. Scanner imports, human test outcomes and an executed manifest retest carry different evidence. Record the owner, acceptance criterion and due date for each outstanding item in the private review tracker.

## Post-quantum evidence

Use the existing `crypto-inventory`, `cbom-triage`, `handshake-evidence` and `x509-evidence` commands for complementary views of the same deployment. Preserve their input hashes and distinguish declared algorithms from observed negotiation. [Repository comparison and validation](comparative-review.md)
