# Timelines from disk, memory, and logs

## Technical overview and architecture

The timeline integrates times of creation, writing, event and ingestion, tied to context. Memory reveals state at the moment of acquisition.

## Prerequisites

 Identify fonts, formats, drive, clock offset, boot IDs, and memory collection or proof disk.

## Invariants and trust boundaries

 Register raw and normalized timestamp, offset and trust. Order relationships are only strong with temporal consistency or explicit causality.

## Failure classes, evidence, and false positives

Local TZ, skew, replay and ingestive latency can produce wrong orders. PID can be reused after closure.

## Authorized assessment and evidence interpretation

Compare fictitious events by host, boot, PID, sequence and timeout. Use uncertainty intervals when clocks are not comparable.

## Mitigation, contextual impact, and retesting

Synchronize clocks, preserve series and enrich with stable IDs. Retest observability with known delay and controlled origin. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

The absence of artifact may result from partial collection. Treat negative conclusions as conditional to coverage.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/86/final)

## Related article

- Chain of custody, integrity and forensic derivatives

Origin in CyberSec 2.0.2: `forense-timeline`. The primary source and applicable versions are in the text. SHA-256 of the original body: `e4133b25cdc04647390fed15a29d70f82d705b1028e6ac5fa0ff1ab665a9cdf0`.
