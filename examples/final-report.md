# Security assessment handoff

Revision `synthetic-fixture`

Ledger SHA-256 `35450b32fb0fa7dbb2aa385ac39dbfc723781f93995f8049f174a3e018d16f59`

Counts refer to review areas. Verified references establish document identity and pointer existence. Control effectiveness and remediation require separate outcome evidence.

## Summary

- references-verified: 1
- evidence-gap: 0
- pending: 1
- not-reviewed: 11
- out-of-scope: 1

## Work performed and remaining actions

| Area | Declared | Evidence result | Methods | Next action |
| --- | --- | --- | --- | --- |
| application-authorization | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| identity-and-sessions | out-of-scope | out-of-scope | — | Confirm the recorded exclusion and assign responsibility for any residual risk. |
| input-and-output | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| business-logic | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| dependencies | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| secrets | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| infrastructure | reviewed | references-verified | configuration-review | Have the reviewer check whether the cited observations support the control conclusion. |
| runtime | pending | pending | — | Finish the declared review and record its evidence and outcome. |
| cryptography | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| data-and-privacy | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| ci-and-release | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| agents-and-integrations | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| monitoring | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |
| resilience | not-reviewed | not-reviewed | — | Assign a reviewer and collect evidence or document an explicit scope decision. |

## Executed Kubernetes policy retest

Observed on the supplied manifest pair. An unmatched declaration requires manual comparison. Runtime behavior and deployment revision require independent evidence.

- Before `78ff0c57554493117de44fbb93195ebfe1430627e315df2d0a1507512f258a74` (18 checks)
- After `b4d9abe2a34fb9eb6c80e4983205be70b64308e7849e9dccdd9fbdfbbf5b78cb` (18 checks)

Ledger cites the input hashes: before=True, after=False

| Rule | Corrected | Requires review after retest | Unresolved after retest | Unmatched |
| --- | --- | --- | --- | --- |
| K01 | 1 | 0 | 0 | 0 |
| K02 | 1 | 0 | 0 | 0 |
| K08 | 0 | 1 | 0 | 0 |
| K10 | 0 | 1 | 0 | 0 |

## Evidence trace

- identity-and-sessions — scope decision at `/areas/2/reason`.
- infrastructure — scope decision at `/areas/0/reason`.
  - `/areas/0/evidence/0` — verified-reference, SHA-256 `78ff0c57554493117de44fbb93195ebfe1430627e315df2d0a1507512f258a74`.
- runtime — scope decision at `/areas/1/reason`.
