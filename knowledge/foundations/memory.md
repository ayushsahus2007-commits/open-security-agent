---
id: "foundations-memory"
domain: "foundations"
title: "Virtual memory, ownership, allocation lifetimes, and evidence"
source_url: "https://www.cisa.gov/resources-tools/resources/case-memory-safe-roadmaps"
source_version: "CISA The Case for Memory Safe Roadmaps / CWE Top 25 / LLVM sanitizer documentation"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-787", "CWE-125", "CWE-416", "CWE-415", "CWE-119"]
owasp_ids: []
asvs_chapters: ["V15"]
attack_ids: ["T1203", "T1068", "T1190"]
related_ids: ["binaries-binary-mitigations", "foundations-compilers", "foundations-computer-architecture", "research-diagnostics"]
---
# Virtual memory, ownership, allocation lifetimes, and evidence

## Control objective

Memory-unsafe code lets input reach memory it should not: outside an object's bounds (spatial safety) or after the object's lifetime has ended (temporal safety). The result ranges from information disclosure to arbitrary code execution, and out-of-bounds write, out-of-bounds read and use after free are standing entries in the CWE Top 25. Inventory all C, C++ and assembly, `unsafe` blocks in Rust, cgo and `unsafe` in Go, JNI and native extensions for Python or Node.js, every parser of untrusted formats, and any of this code that runs with privilege.

## Architecture and review signals

- Spatial: a length taken from input and used in `memcpy`, `alloca`, an array index or an allocation size with no upper bound; `strcpy`, `sprintf`, `gets`; `malloc(n * size)` where the multiplication can wrap; signed and unsigned values mixed in a length comparison; off-by-one on terminators.
- Temporal: a pointer kept after `free` or `realloc`; iterators or references held across a container mutation; callbacks holding raw pointers to objects owned elsewhere; double free on error paths; the address of a stack variable returned or stored.
- Uninitialised reads: structures copied to the network or to user space with padding bytes, `malloc` results used before being written.
- Safe-language boundaries: Rust `unsafe` with no `// SAFETY:` comment stating the invariant, `slice::from_raw_parts`, `transmute`, `get_unchecked`, `Vec::set_len`; FFI calls where the other side's ownership and lengths are assumed, not checked.
- Hand-written allocators, pools, arenas and reference counting; unions and casts that reinterpret one type as another.
- Shipped binaries without stack protector, PIE, RELRO or control-flow integrity. Mitigations raise the cost of exploitation; they do not remove the bug.

## Defensive pattern

Write new components that parse untrusted input in a memory-safe language, as CISA's roadmap guidance asks, and confine the remaining unsafe code to small modules behind a safe API that validates every length and lifetime. In C++ use `std::span`, `.at()`, smart pointers and library assertions (`-D_GLIBCXX_ASSERTIONS`); in C use length-carrying interfaces and `-D_FORTIFY_SOURCE=3`. Use a hardened allocator and Arm memory tagging where the platform has them. Run parsers in a low-privilege, sandboxed process so a corrupted parser cannot reach secrets.

Treat ASLR, non-executable data, stack canaries, CFI and shadow stacks as depth. A finding in unsafe code is not closed because a mitigation is present.

## Verification

Build with `-fsanitize=address,undefined`, and with `-fsanitize=memory` for uninitialised reads, then run the tests and a coverage-guided fuzzer (libFuzzer via `-fsanitize=fuzzer`, AFL++, `cargo fuzz`) on each parser with the corpus kept in CI. Run `cargo miri test` on Rust code that contains `unsafe`. Good evidence for a finding is the input file, the commit, and the sanitizer report with bug type, access address and the allocation and free stack traces. A crash alone is not enough; it may be a harmless null dereference. Confirm mitigations on the released binary with `checksec`.

## Primary references

- [CISA: The Case for Memory Safe Roadmaps](https://www.cisa.gov/resources-tools/resources/case-memory-safe-roadmaps)
- [CWE Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/)
- [Clang AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html)
- [Clang MemorySanitizer](https://clang.llvm.org/docs/MemorySanitizer.html)
- [libFuzzer: a library for coverage-guided fuzz testing](https://llvm.org/docs/LibFuzzer.html)
- [The Rustonomicon](https://doc.rust-lang.org/nomicon/)
