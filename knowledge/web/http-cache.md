---
id: "web-http-cache"
domain: "web"
title: "HTTP shared cache: cache poisoning, web cache deception and cache keys"
source_url: "https://www.rfc-editor.org/rfc/rfc9111.html"
source_version: "RFC 9111 (HTTP Caching) / RFC 9110 / PortSwigger Research on web cache poisoning and web cache deception / ASVS 5.0 V14"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-349", "CWE-524", "CWE-436"]
owasp_ids: ["A02:2025", "A06:2025"]
asvs_chapters: ["V4", "V13", "V14"]
attack_ids: []
related_ids: ["web-request-smuggling", "web-xss", "web-open-redirect-url-parsing", "cloud-iac-serverless-edge"]
---
# HTTP shared cache: cache poisoning, web cache deception and cache keys

## Control objective

A shared cache (CDN, reverse proxy, API gateway) decides whether two requests are the same by comparing a cache key, usually method, host and path with some or all of the query string. In cache poisoning, an input that is not part of the key (an unkeyed header, cookie or parameter) changes the response, the altered response is stored, and every later visitor receives it. In web cache deception, the cache and the origin disagree about what a URL means, so a private, per-user response is stored under a URL the cache treats as a public static file, and an attacker fetches it. Inventory every caching layer, its key, its cacheability rules, and which origin responses vary by user.

## Architecture and review signals

- Origin code that reflects or acts on headers the cache does not key: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`.
- Query parameters excluded from the key (tracking parameters such as `utm_content`) that the origin still reads.
- A response that depends on a request header without listing it in `Vary`, or a cache configured to ignore `Vary`.
- Cache rules based on file extension or path prefix (`*.css`, `*.js`, `/static/*`) applied to URLs that the origin routes to dynamic handlers, for example `/account/profile.css` or `/account;x.js`.
- Disagreement on delimiters and normalisation between cache and origin: `;`, encoded `%2f`, `%23`, `%3f`, dot segments, trailing slashes, case.
- Authenticated or personalised responses sent without `Cache-Control: no-store` or `private`, or with `Set-Cookie` and a public cache lifetime.

## Defensive pattern

Make the key cover every input that changes the response, or remove the input. Strip unneeded forwarding and override headers at the edge, and build absolute URLs from configuration, not from request headers. Where a header must vary the response, add it to the key or to `Vary`. For any response that depends on the session, send `Cache-Control: no-store` from the origin, and configure the cache to honour origin directives instead of overriding them by extension. Cache static assets only under a dedicated host or prefix that serves no dynamic content. Make the origin strict: unknown path suffixes return 404 instead of falling back to the parent route.

## Verification

On a test deployment, add a unique cache-buster query parameter, send a request with a canary value in each candidate unkeyed header and parameter, then repeat without it. If the canary appears in the second response, the input is unkeyed and reflected. Read `Age`, `X-Cache`, `CF-Cache-Status` or `Cache-Status` to confirm hits and misses. For deception, sign in as a test user, request private pages with static suffixes and delimiters appended (`/account/x.css`, `/account;x.css`), then fetch the same URLs without cookies and expect no user data and no cache hit. Assert in an automated test that every authenticated route returns `Cache-Control: no-store` or `private`.

## Primary references

- [RFC 9111, HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111.html)
- [RFC 9110, HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)
- [PortSwigger Research, Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning)
- [PortSwigger Web Security Academy, Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [PortSwigger Research, Gotta cache 'em all: bending the rules of web cache exploitation](https://portswigger.net/research/gotta-cache-em-all)
- [MDN, Cache-Control header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control)
- [MITRE CWE-524](https://cwe.mitre.org/data/definitions/524.html)
