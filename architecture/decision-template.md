# Write a security architecture decision

1. Name a business action, its owner and the harm if the wrong principal can perform it. Draw where identity, data ownership or failure handling changes.
2. Write an invariant using an observable outcome. Specify which state transition must be atomic and what the caller sees on a timeout.
3. Compare at least two feasible designs on trust, availability, deployability, ownership and rollback. Document the cost accepted and who carries it.
4. Add one permitted case, one denied case and one dependency-failure case. Select evidence the reviewer can reproduce using ordinary fixtures.
5. List remaining assumptions, the owner who can verify them and the event that should reopen the decision. Record the revision, date and acceptance test.

Example decision records cover [tenant jobs](tenant-jobs.md), [independent approval](assurance.md) and [policy adapters](policy-adapters.md).

[NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final)
