# Tenant isolation across queues and caches

A user requests an invoice export. The API authenticates a human, the queue persists a request and a worker writes an object. Each step uses a different identity. A review of the controller alone misses two decisions.

## Invariant

A completed export must belong to the same tenant and object set that the worker was permitted to read at execution time. Define product policy for work queued before revocation. Here we choose to cancel it. The download service checks the current principal independently.

| Boundary | Authority and data | Evidence to collect |
| --- | --- | --- |
| API → queue | Server binds tenant from membership and validates invoice scope. Record an opaque job ID. | Unit test with two fabricated tenants and the same local invoice number. |
| Queue → worker | Worker loads the job by server-issued ID and obtains current policy. | Synthetic revoked-membership job reaches a terminal denied state. |
| Worker → store | Write path and lookup both use tenant and export ID. | Compare keys for two tenants. Assert data never enters a shared cache entry. |
| Store → download | Issue short-lived read access for the selected export after authorization. | Exercise expiry and valid access with a fake clock and a fake object store. |

## Decision and alternatives

Checking membership only when the API accepts the job is cheaper. Checking again at execution shortens the revocation window and makes the policy store a runtime dependency. If it is unavailable, defer delivery, record the reason and bound retries. Deleting storage immediately is independent of denying new downloads. A previously issued URL may still be valid until its own expiry.

## Acceptance evidence

Record policy version, job outcome and opaque correlation ID. Omit invoice contents, raw signed links and credentials. Track deferred jobs separately from policy denials so an outage does not look like successful enforcement. The [existing identity review](../knowledge/apis/tenant-isolation.md) covers the corresponding application review.

[OWASP Application Security Verification Standard](https://asvs.owasp.org/)

## Run the design example

The [SQLite example](../examples/tenant_jobs/policy.py) binds the enqueue decision to actor, tenant and invoice. The worker rechecks membership when creating the delivery in a write transaction. The tests cover same-numbered invoices across tenants, revoked membership, normal delivery and a repeated delivery. Run `python3 -m unittest discover -s tests -p test_architecture.py -v`. The model covers queue and delivery policy inside one database. Download authorization and distributed object storage remain design requirements.
