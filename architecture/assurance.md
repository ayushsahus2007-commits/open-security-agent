# Architecture decision record for privileged approvals

## Context and policy

A payroll operator can propose changing a payout destination. A second person must approve it. Help desk staff must recover access without gaining authority to approve their own proposal. The concern is independence across recovery, approval and execution.

## Decision

Keep proposals and approvals as distinct records attached to stable principal IDs. Execute only once in a transaction that checks distinct principals, proposal version, expiry and both roles. Display the destination change clearly to the approver. Expire pending approvals on material edits. Offer a visible escalation path for legitimate payroll deadlines.

## Alternatives and cost

A second click from the same session is cheaper but does not establish an independent actor. Manual out-of-band review offers independence at the cost of delay and weak auditability unless the decision is bound to the precise proposal. Separate approval adds staffing requirements. Measure abandonment, recovery use and median approval time alongside blocked same-actor approvals.

## Fitness checks and residual risk

In a test database use two fabricated staff accounts. Verify that edits invalidate approval, a valid approval commits once after retry, and removal of the approving role before execution blocks the change under the chosen policy. Correlate event IDs without storing account numbers. A passing test cannot establish that the organization actually controls the two accounts independently. Obtain owner evidence for that assumption.

[Security Engineering, Ross Anderson](https://www.cl.cam.ac.uk/archive/rja14/book.html)
