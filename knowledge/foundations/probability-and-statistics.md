---
id: "foundations-probability-and-statistics"
title: "Prevalence, accuracy and uncertainty in detection"
domain: "foundations"
subdomain: "probability-and-statistics"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/61/r3/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.661431+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["detection-detection-contract"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "b6571e8706ad6e05460f74eebade863e67d2711f7afd405c3ca17b3194bc5b4a"
---
# Prevalence, accuracy and uncertainty in detection

## Model and invariant

For prevalence p, sensitivity s and false positive rate f, PPV = ps / (ps + (1-p)f). With p=0.001, s=0.95 and f=0.01, the value is about 8.7%. A low rate of false positives can generate large volume in a rare population.

## Border of trust and interpretation

Expected positives, eligible intake, alerts and confirmation. Estimate metrics by temporal cut, source and version and examine variation by family, as correlated samples reduce the effective size.

## Validation with synthetic evidence

Use synthetic count of TP, FP and FN with and without events lost in ingestion. Calculate the effect on accuracy, recall and screening load. Register entries, environment version, expected results, observed and sample limitations.

## References

- [Primary source](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [Application to safety](../detection/detection-contract.md)
