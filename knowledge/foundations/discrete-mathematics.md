---
id: "foundations-discrete-mathematics"
domain: "foundations"
title: "Discrete logic and policy specification"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
source_version: "AWS IAM policy evaluation logic / Cedar and OPA documentation / NIST SP 800-162"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-863", "CWE-783", "CWE-697"]
owasp_ids: ["A01:2025"]
asvs_chapters: ["V8"]
attack_ids: []
related_ids: ["cloud-iam-multicloud", "apis-object-and-function-authorization", "apis-tenant-isolation", "foundations-formal-methods"]
---
# Discrete logic and policy specification

## Control objective

An access policy is a Boolean function over sets of principals, actions and resources. A mistake in negation, operator precedence, wildcard scope, rule combination or a forgotten case grants access nobody intended, and reading the rules one at a time will not reveal it. Inventory each policy language in use (IAM JSON, OPA Rego, Cedar, role bindings, database policies, `if` chains in application code), how it combines rules, and what it decides when no rule matches or evaluation fails.

## Architecture and review signals

- The decision when nothing matches or an error occurs. It must be deny. Look for `default allow = true` in Rego, a `catch` block that returns allowed, or an undefined value treated as truthy.
- Negated matching: IAM `NotAction`, `NotResource` or `NotPrincipal` with `"Effect": "Allow"` grants everything outside a small set, including actions the provider adds later.
- Precedence and De Morgan errors: `if (!isAdmin && !isOwner || isPublic)`, or `!(a && b)` rewritten as `!a && !b`. Mixed `&&` and `||` without parentheses in authorization code is a finding until proven correct.
- Set operators over missing keys: IAM `ForAllValues:` conditions evaluate to true when the key is absent or empty, so they need a paired `Null` check.
- Wildcards and prefixes: `"Resource": "*"`, `arn:aws:s3:::app-*`, unanchored regular expressions, a `/admin` prefix that also matches `/administrator`.
- Order-dependent rule lists (firewalls, proxy `location` blocks, ACLs) where a broad allow sits above a specific deny.
- Transitive relations: nested groups and role hierarchies that reach further than the diagram; boundary errors such as `>=` where `>` was meant in tier or limit checks.

## Defensive pattern

State the intent as invariants that can be checked by machine, for example "no principal outside tenant T can read T's objects" and "no statement allows `iam:*` on `*`". Use engines with deny by default and deny-overrides semantics: in AWS an explicit deny beats any allow, and in Cedar any matching `forbid` beats every `permit`. Prefer explicit allow-lists of enumerated actions to negation, anchor every pattern, and parenthesise every mixed expression.

For each rule, write a decision table that covers every combination of its inputs, including the attribute being absent. Run policy linters and analysers in CI (`aws accessanalyzer validate-policy`, `opa test`) and block merges on new findings.

## Verification

Generate the full cross-product of the attributes a rule reads (role, ownership, tenant match, resource state, attribute missing) and compare the engine's decision to the expected table; a row with no expected value is a specification gap. Run `opa test -v --coverage` and require the deny branches to be covered. In a test account, evaluate fixtures with `aws iam simulate-custom-policy` and expect `implicitDeny` or `explicitDeny` for every out-of-scope action. Add a property test: adding an attribute the rule does not mention never turns a deny into an allow.

## Primary references

- [AWS IAM: Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [AWS IAM: Single-valued and multivalued context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html)
- [Cedar: How authorization decisions are made](https://docs.cedarpolicy.com/auth/authorization.html)
- [Open Policy Agent: Policy testing](https://www.openpolicyagent.org/docs/latest/policy-testing/)
- [NIST SP 800-162: Guide to Attribute Based Access Control](https://csrc.nist.gov/pubs/sp/800/162/upd2/final)
- [CWE-783: Operator Precedence Logic Error](https://cwe.mitre.org/data/definitions/783.html)
