---
id: "research-diagnostics"
domain: "research"
title: "Sanitizers, static warnings and triage of regressions"
source_url: "https://clang.llvm.org/docs/AddressSanitizer.html"
source_version: "Clang AddressSanitizer, UndefinedBehaviorSanitizer, ThreadSanitizer and MemorySanitizer docs / Linux kernel KASAN docs / GCC static analyzer options / SARIF 2.1.0"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-416", "CWE-787", "CWE-125", "CWE-362", "CWE-908", "CWE-190"]
owasp_ids: ["A06:2025", "A10:2025"]
asvs_chapters: ["V15"]
attack_ids: []
related_ids: ["research-root-cause", "research-false-positive-rebuttal", "foundations-memory", "binaries-binary-mitigations"]
---
# Sanitizers, static warnings and triage of regressions

## Control objective

Sanitizers and static analyzers turn silent memory, concurrency and undefined-behaviour defects into reports. Triage fails when the crash stack is taken as the location of the bug when it is only where corruption was noticed, when distinct bugs are merged because they share a top frame, when a static warning is closed without checking reachability, or when "no report" is read as "no bug" for a defect class the tool does not cover. Inventory which sanitizers run in CI and under fuzzing, which static analyzers run with which rule sets, and how findings are deduplicated and assigned.

## Architecture and review signals

- CI with tests but no sanitizer job, or only AddressSanitizer. Each tool covers a class: ASan finds out-of-bounds access and use-after-free; UBSan finds signed overflow and invalid shifts; ThreadSanitizer finds data races; MemorySanitizer finds reads of uninitialised memory.
- Reports without symbols: missing `-g` and `-fno-omit-frame-pointer`, or no build ID linking the report to the binary and commit.
- UBSan run in its default recover mode, so the CI job passes while errors scroll by (`-fno-sanitize-recover=undefined` makes them fatal).
- Suppressions and `__attribute__((no_sanitize))` annotations with no linked issue.
- MemorySanitizer used with uninstrumented libraries, which produces false reports.
- Kernel or driver code tested without KASAN (`CONFIG_KASAN`).
- Static analysis findings exported without a stable fingerprint, so the same warning reappears as new after each refactor.

## Defensive pattern

Build dedicated sanitizer configurations: `-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1` for test and fuzz jobs, and separate ThreadSanitizer and MemorySanitizer builds, because these cannot be combined with ASan. Clang documents a typical slowdown of 2x for ASan and 3x for MSan, which fits CI but not production. Run static analysis (`scan-build`, `clang-tidy`, `gcc -fanalyzer`) on every change and emit SARIF, so new findings can be diffed against a baseline and block a merge.

Read all the stacks in a report. An ASan use-after-free report shows the invalid access, the free and the allocation; the defect usually sits in the lifetime logic between free and access, not in the crashing frame. Deduplicate by bug type plus allocation and free stacks, not by top frame alone. Reduce the input to a minimal reproducer, find the introducing commit with `git bisect run`, and keep the reproducer as a regression test. For a static warning, decide reachability from the function's contract before closing it.

## Verification

In a test branch, add a fixture with one planted defect per class (heap overflow, use-after-free, signed overflow, data race, uninitialised read) and confirm each CI job fails with a report that shows file and line. Introduce a known static-analysis warning in a scratch change and confirm the SARIF diff blocks the merge. For a past fixed bug, confirm the regression test fails under the sanitizer on the parent of the fix and passes on the fix.

## Primary references

- [Clang AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html)
- [Clang UndefinedBehaviorSanitizer](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html)
- [Clang ThreadSanitizer](https://clang.llvm.org/docs/ThreadSanitizer.html)
- [Clang MemorySanitizer](https://clang.llvm.org/docs/MemorySanitizer.html)
- [Kernel Address Sanitizer (KASAN)](https://docs.kernel.org/dev-tools/kasan.html)
- [GCC static analyzer options](https://gcc.gnu.org/onlinedocs/gcc/Static-Analyzer-Options.html)
- [SARIF Version 2.1.0, OASIS Standard](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
