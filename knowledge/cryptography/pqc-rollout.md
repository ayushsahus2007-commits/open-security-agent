---
id: "cryptography-pqc-rollout"
domain: "cryptography"
title: "Hybrid TLS rollout, interoperability and performance"
source_url: "https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final"
source_version: "NIST CSWP 39 upd1, June 2026"
language: "en"
review_status: "editorial"
cwe_ids: []
sha256: "43114555d786658aed53533ec7f64aca0d82282da61d8d1f0aaea1da75878283"
---
# Hybrid TLS rollout, interoperability and performance

## Define crypto agility at the deployment boundary

Record which operator can change the negotiated group, how policy reaches each TLS terminator and which clients can consume it. Keep the key establishment policy and the certificate signature policy independently visible. Inventory old clients, constrained devices, load balancers and disaster recovery paths. Obtain the protocol and provider's documented implementation of the chosen construction.

## Benchmark a hybrid handshake

Compare X25519 and X25519MLKEM768 under the same provider, TLS version, certificate, transport and trust settings. Capture the negotiated group on each successful connection. Measure full handshakes separately from resumed sessions and key CPU time separately from process startup. Include bytes in each direction, error counts, median and tail latency, and peak memory on constrained clients. Larger key shares can expose path MTU or middlebox limits. A single loopback run cannot establish service capacity or user latency.

## Acceptance and rollback

Define acceptable error rate and latency from the service budget before rollout. Verify the oldest supported client, an incompatible client, a recovery endpoint and an already upgraded client. If the policy requires hybrid negotiation, an incompatible client should produce the documented refusal. Keep fallback policy explicit when classical compatibility is allowed and monitor its use. Define an owner and expiry for each exception. Recheck signed software, certificate chains and stored ciphertext separately after a transport change.

## Quantum computing and QKD

Post-quantum algorithms run on ordinary computers. Quantum key distribution uses specialized physical links and still requires endpoint authentication. Its deployment and threat model differ from a software update to a TLS library. Assess an accelerator against a named workload, upload and execution costs, data locality and an equivalent classical baseline before adding it to a review agent.

## References

- [NIST crypto agility guidance](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
- [OpenSSL supported groups and key shares](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [NSA discussion of quantum key distribution](https://www.nsa.gov/Cybersecurity/Quantum-Key-Distribution-QKD-and-Quantum-Cryptography-QC/)
