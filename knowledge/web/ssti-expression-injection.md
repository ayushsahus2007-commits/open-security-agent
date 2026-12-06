---
id: "web-ssti-expression-injection"
domain: "web"
title: "Server-side template injection (SSTI) and expression language injection"
source_url: "https://cwe.mitre.org/data/definitions/1336.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V1"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1336", "CWE-917"]
owasp_ids: ["A05:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190"]
related_ids: ["web-xss", "web-command-code-injection"]
---
# Server-side template injection (SSTI) and expression language injection

## Control objective

Template and expression injection occur when user-controlled strings are compiled as template source or expression-language syntax rather than passed as context data. Audit email builders, PDF/invoice generators, CMS themes, notification formatters, workflow rule engines, and dynamic validation messages across Jinja2, Twig, Freemarker, Velocity, Thymeleaf, EJS, Pug, Handlebars, SpEL, OGNL, and MVEL.

## Architecture and review signals

- Calls that concatenate untrusted input into a template string (`render_template_string`, `Template(user_text).render()`, `ejs.render(user_input)`).
- User-editable templates or custom report formulas executed in a full-featured template engine with access to globals, class loaders, or reflection.
- Expression-language evaluation on untrusted parameters in Spring (`SpEL`), Struts (`OGNL`), or custom rule/pricing engines.

## Defensive pattern

Always load static templates from trusted version-controlled files and pass untrusted values strictly as bound data variables. When user-customizable templates are a product requirement, use a logic-less template engine (such as Mustache) or a tightly restricted AST evaluator with an explicit allowlist of safe variables and zero access to runtime globals, attributes, or reflection. Enable autoescaping for HTML/XML contexts.

## Verification

Supply benign fixture strings containing template delimiters (for example `{{7*7}}` or `${7*7}`) as data fields (such as a customer name or email subject) and assert that the rendered output preserves the literal characters unchanged rather than evaluating arithmetic. Evidence is the template call site and regression test result.

## Primary references

- [MITRE CWE-1336](https://cwe.mitre.org/data/definitions/1336.html)
- [MITRE CWE-917](https://cwe.mitre.org/data/definitions/917.html)
- [OWASP ASVS 5.0 V1 Encoding and Sanitization](https://owasp.org/www-project-application-security-verification-standard/)
