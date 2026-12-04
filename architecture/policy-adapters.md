# One policy across HTTP, workers and database adapters

In a billing service, callers used to make their own decision about who could release an invoice. A background import later acquired a second path. Put the release decision in the use case. Inputs are the verified principal, invoice owner, approval state and a clock. The HTTP handler interprets credentials, a repository reads facts and a transaction records the release.

## Dependency rule

The use case accepts a narrow fact reader and transaction boundary. It returns permitted, denied or evidence unavailable. HTTP status codes, ORM rows and vendor SDK exceptions stay in adapters. Enforce that separation with an import test over the core package. Run the same decision table against the in-memory and database adapters before replacing either one.

| Input | Expected decision | Observable consequence |
| --- | --- | --- |
| Same tenant, authorized approver, unreleased invoice | Permit | Exactly one release event. |
| Different tenant, valid user | Deny | No release or outbox event. |
| Approval lookup unavailable | Defer | Retryable operational event, no business mutation. |
| Retry after successful commit | Return original receipt | Count of release events remains one. |

## Change budget and rollback

Move one caller first, compare outcomes on synthetic fixtures, then migrate the worker. Use a storage uniqueness constraint at the transaction boundary. A process-local mutex cannot establish uniqueness across workers. Preserve the old receipt format while existing clients drain. Roll back a caller independently until both paths share the transaction contract.

[Secure Software Development Framework](https://csrc.nist.gov/pubs/sp/800/218/final)
