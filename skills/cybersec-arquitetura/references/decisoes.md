# Review matrix

| Question | Expected evidence |
|---|---|
| Who decides to access the appeal? | Effective identity, policy, code path and dependent operations |
| Where is there dependence that changes state? | Requisition flow, transaction, queue and compensation |
| What happens if the consumer receives the same message twice? | Rule of Idempotence, Key and Transactional Border |
| Is the change compatible? | Current Callers, Persistent Formats, Rollout and Secure Return |
| When is it possible to reverse? | Criteria for pause, irreversible step and verification after rollback |
| What improvement can be demonstrated? | Existing test or fixture local, version and result observed |

For an ADR, register title, status, date, requirement, alternatives,
 decision, consequences and condition that would justify revisiting the choice.
Use the project domain vocabulary. Preserve differences between
 documentation and runtime in the registration until checking the origin of each.

## Synthetic example

 Two modules use distinct customer identifiers.
define a translation point, authority over the link table and
 how to treat a delayed message after change of permission.
 acceptance covers legitimate mapping and expected rejection when missing
 authority. Reversal preserves the messages already persisted.
