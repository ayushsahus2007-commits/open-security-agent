---
id: "foundations-compilers"
domain: "foundations"
title: "Compilers, undefined behavior, and build artifacts"
source_url: "https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html"
source_version: "OpenSSF Compiler Options Hardening Guide for C and C++ / GCC and Clang documentation"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-733", "CWE-14", "CWE-758", "CWE-190"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V15"]
attack_ids: []
related_ids: ["foundations-side-channels", "binaries-binary-mitigations", "foundations-memory", "binaries-binary-formats-abi"]
---
# Compilers, undefined behavior, and build artifacts

## Control objective

The source a reviewer reads is not the program that runs. An optimising compiler may assume undefined behavior never happens and delete the check that depended on it, remove a `memset` that scrubs a key because the buffer is never read again, or turn branch-free constant-time code into a secret-dependent branch. The shipped binary may also lack the hardening the team believes is enabled. The cost is an overflow check that exists in source but not in machine code, secrets left in memory, timing leaks, and bugs that are easier to exploit. Inventory compilers and versions, optimisation levels, flags per target including vendored code, and the exact artifact that is released.

## Architecture and review signals

- Overflow tests written after the arithmetic: `if (a + b < a)` on signed integers or `if (ptr + len < ptr)`. The compiler may fold these to false. Expect `__builtin_add_overflow` or checked arithmetic.
- A null test after the dereference (`x = p->f; if (!p) return;`), which GCC may remove unless `-fno-delete-null-pointer-checks` is set.
- `memset(key, 0, n)` before `free` or return, with no `explicit_bzero`, `memset_s`, `SecureZeroMemory` or `OPENSSL_cleanse` (CWE-14).
- Constant-time comparison or selection written in plain C with no test on the emitted assembly. A compiler upgrade or a different `-O` level can reintroduce a branch.
- Shifts by the type width or more, type punning that breaks strict aliasing, uninitialised locals assumed to be zero.
- Build files where the release target drops flags used in debug, or sets `-fno-stack-protector` or `-z execstack`; sanitizers never run in CI.
- Artifacts that cannot be rebuilt bit for bit from the tagged source, or a release toolchain that differs from the CI toolchain.

## Defensive pattern

Apply the OpenSSF baseline to every target: `-O2 -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstrict-flex-arrays=3 -fstack-clash-protection -fstack-protector-strong -fPIE -pie -Wl,-z,relro -Wl,-z,now`, plus `-fcf-protection=full` on x86_64 and `-mbranch-protection=standard` on AArch64. For code that cannot be shown free of undefined behavior, add `-fno-strict-overflow`, `-fno-strict-aliasing`, `-fno-delete-null-pointer-checks` and `-ftrivial-auto-var-init=zero`.

Clear secrets with a function the compiler is not allowed to elide. Take constant-time primitives from a reviewed library instead of writing them. Record the compiler version and flags with each release, and aim for reproducible builds so the binary can be tied to the reviewed source.

## Verification

Build a test target with `-fsanitize=undefined,address -fno-sanitize-recover=all` and run the unit tests and fuzz corpus; expect no reports. Inspect the shipped binary, not the build file: `checksec --file=<bin>`, or `readelf -lW <bin>` for a `GNU_RELRO` segment and a `GNU_STACK` without the execute flag, `readelf -d` for `BIND_NOW`, and `readelf -h` for type `DYN` (PIE). Disassemble the zeroisation path with `objdump -d` at the release optimisation level and confirm the stores remain. Build twice in clean environments and compare SHA-256 digests.

## Primary references

- [OpenSSF Compiler Options Hardening Guide for C and C++](https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html)
- [GCC: Options That Control Optimization](https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html)
- [Clang UndefinedBehaviorSanitizer](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html)
- [SEI CERT C MSC06-C: Beware of compiler optimizations](https://wiki.sei.cmu.edu/confluence/display/c/MSC06-C.+Beware+of+compiler+optimizations)
- [CWE-733: Compiler Optimization Removal or Modification of Security-critical Code](https://cwe.mitre.org/data/definitions/733.html)
- [Reproducible Builds documentation](https://reproducible-builds.org/docs/)
