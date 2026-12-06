---
id: "cloud-iac-serverless-edge"
domain: "cloud"
title: "IaC drift, cloud metadata, serverless functions and edge runtimes"
source_url: "https://cwe.mitre.org/data/definitions/732.html"
source_version: "CWE 5.0 / CIS Benchmarks"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-16", "CWE-732", "CWE-269", "CWE-918"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V13"]
attack_ids: ["T1552.005", "T1530"]
related_ids: ["cloud-iam-multicloud", "cloud-storage-keys-and-data", "web-ssrf"]
---
# IaC drift, cloud metadata, serverless functions and edge runtimes

## Control objective

Infrastructure as Code (Terraform, OpenTofu, CloudFormation, Pulumi, Helm) and serverless/edge platforms (AWS Lambda, Cloud Functions, Cloudflare Workers, Vercel Functions) define the effective perimeter of modern software. Audit declared IaC templates alongside runtime drift, metadata service protections, function event inputs, and warm-execution state isolation.

## Architecture and review signals

- Publicly accessible storage buckets, databases, or security groups (`0.0.0.0/0` on management or database ports) in Terraform/CloudFormation/Helm modules.
- Compute instances or clusters still permitting IMDSv1 (unauthenticated HTTP metadata token retrieval) instead of requiring IMDSv2 with hop limit 1.
- Serverless functions sharing one overly broad IAM execution role across unrelated endpoints, or storing per-request user/tenant data in module-level globals that persist across warm invocations.
- Edge middleware handling auth or rewrites with divergent path normalization compared to the origin server, or trusting client-supplied `x-middleware-*` / `x-forwarded-*` headers.

## Defensive pattern

Enforce least-privilege per-function IAM roles, block public storage access at the account/organization level, require IMDSv2, and scan IaC plans (not just raw modules) in CI with policy-as-code checks. Keep serverless handlers stateless across invocations by scoping all request context and temporary `/tmp` files strictly to the invocation lifecycle. Strip untrusted internal headers at the edge/ingress boundary and reconcile IaC state against deployed cloud inventory.

## Verification

Evaluate IaC declarations with Checkov or equivalent policy checks and verify resolved Terraform plan JSON before deployment. Add unit tests confirming serverless handlers do not leak state between consecutive fixture invocations with different tenants, and record whether deployed cloud configuration was verified separately from local templates.

## Primary references

- [MITRE CWE-732](https://cwe.mitre.org/data/definitions/732.html)
- [MITRE CWE-16](https://cwe.mitre.org/data/definitions/16.html)
- [AWS Lambda Security Best Practices](https://docs.aws.amazon.com/lambda/latest/dg/lambda-security.html)
