---
id: "offensive-reconnaissance-attack-surface"
domain: "offensive"
title: "Reconnaissance and attack-surface mapping"
source_url: "https://attack.mitre.org/tactics/TA0043/"
source_version: "MITRE ATT&CK v20.1 (October 2026) / OWASP WSTG 4.2 / NIST SP 800-115 / PTES Intelligence Gathering"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-200", "CWE-497"]
owasp_ids: ["A02:2025", "A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1595", "T1595.002", "T1592", "T1589", "T1590", "T1591", "T1596", "T1593", "T1526", "T1580"]
related_ids: ["offensive-engagement-authorization-scope", "offensive-active-enumeration-service-discovery", "networking-dns-segmentation", "cloud-iam-multicloud", "research-threat-modeling-architecture-review"]
---
# Reconnaissance and attack-surface mapping

## Control objective

Reconnaissance builds the picture an attacker works from: domains, subdomains, IP ranges, exposed services, technologies, cloud tenants, code repositories, leaked credentials and people. Most of it is passive and draws on public sources (ATT&CK Reconnaissance, TA0043), so an organization cannot detect it and must instead reduce what it leaks. For an authorized test, the deliverable is a complete, deduplicated inventory of the real external surface, because an exploit against an asset nobody knew was exposed is a common breach root cause. The defensive objective is symmetrical: find the surface before an adversary does, then shrink it.

## Architecture and review signals

- Forgotten or shadow assets: stale subdomains pointing at decommissioned hosts or unclaimed cloud resources (subdomain takeover), old microsites, and pre-production environments reachable from the internet.
- Information leakage: verbose banners and headers, directory listings, exposed `.git`/`.env`/backup files, source maps, API docs and internal hostnames in client-side code (CWE-200, CWE-497).
- Identity and credential exposure: employee emails and naming conventions, credentials in public repositories and paste sites, and secrets baked into container images and CI logs (T1589, T1593).
- Technical-database footprint: certificate transparency logs, passive DNS, internet-wide scan data and WHOIS that reveal hosts and relationships (T1596, T1590, T1591).
- Cloud footprint: enumerable storage buckets, public container registries, and tenant or service discovery that maps the provider estate (T1526, T1580).

## Defensive pattern

Keep an authoritative external asset inventory and reconcile it continuously against certificate transparency, passive DNS and the organization's own cloud accounts; an asset the inventory does not know is itself the finding. Remove or authenticate pre-production and admin surfaces. Strip server and framework version banners, disable directory listing, and keep source maps and repository metadata out of production. Monitor public code and paste sites for the organization's secrets and domains, and rotate on exposure. Prevent dangling DNS by deprovisioning records together with the resource. Treat employee-identity leakage as an input to phishing resistance (hardware-backed, phishing-resistant MFA), not something that can be fully suppressed.

## Verification

From an authorized external position only, enumerate the surface and reconcile it against the asset inventory: every live host, certificate and cloud resource should map to a known owner. Confirm dangling-DNS candidates do not resolve to unclaimed infrastructure. Search client-side bundles and response headers for internal hostnames, versions and secrets. Record each exposed asset as evidence with its source, never the leaked secret itself. Because passive recon leaves no trace on the target, test the detection assumption instead: confirm the organization runs attack-surface discovery and monitoring rather than expecting an alert.

## Primary references

- [MITRE ATT&CK, Reconnaissance (TA0043)](https://attack.mitre.org/tactics/TA0043/)
- [MITRE ATT&CK T1595, Active Scanning](https://attack.mitre.org/techniques/T1595/)
- [OWASP WSTG, Information Gathering](https://owasp.org/www-project-web-security-testing-guide/)
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
- [MITRE CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
