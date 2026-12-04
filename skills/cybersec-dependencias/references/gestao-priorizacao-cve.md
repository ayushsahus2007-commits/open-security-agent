# Prioritization with CVE, CWE, CVSS, EPSS and KEV

## Technical overview and architecture

CVE identifies record, CWE describes cause class, CVS expresses technical gravity, EPSS estimates probability according to model and window, KEV records exploration known in the CISA criterion.

## Prerequisites

Get SBOM or inventory, installed version, exposure, service, CVE sources, CVSS, EPSS, KEV and supplier actions.

## Invariants and trust boundaries

 Apply first product and version verification, then context and priority. Register source and timestamp of each signal.

## Failure classes, evidence, and false positives

Backported versions, broad EPC and conflicts between ANC and enrichment confuse coverage. EPSS varies in time and KEV does not cover every event in the world.

## Authorized assessment and evidence interpretation

Cross-reference synthetic data with inventory and confirm correction via compatible release and local evidence. Discuss false positive risk and screening of missing data.

## Mitigation, contextual impact, and retesting

 Create queue by deadline and context, register exception with responsible and deadline, and prioritize correction coverage and exposure mitigation. Evaluate the impact by the asset, the effective authority, and the observable condition described in the analysis.

## Limitations and open questions

 CVS v3 and v4 use different metrics. A CISA deadline has administrative scope-dependent applicability.

## Primary references

- [Primary reference](https://www.first.org/cvss/v4.0/specification-document)
- [Additional reference](https://www.first.org/epss/how-it-works.html)
- [Additional reference](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Related article

- Residual risk reports, retests and coverage metrics

Origin in CyberSec 2.0.2: `gestao-priorizacao-cve`. The primary source and applicable versions are in the text. SHA-256 of the original body: `2d6b65378b967bba55750bcab58a99233b5e55d973873ea4ea61a09fccb00aa1`.
