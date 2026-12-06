---
id: "binaries-binary-mitigations"
domain: "binaries"
title: "ASLR, DEP, CFI, stack canaries, RELRO and shadow stacks: evidence of active mitigations"
source_url: "https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html"
source_version: "OpenSSF Compiler Options Hardening Guide for C and C++ / Linux kernel CET shadow stack docs / MSVC /guard:cf and /CETCOMPAT / Clang CFI"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-693", "CWE-119", "CWE-121", "CWE-787"]
owasp_ids: ["A02:2025", "A06:2025"]
asvs_chapters: ["V13", "V15"]
attack_ids: ["T1203", "T1068", "T1190"]
related_ids: ["binaries-binary-formats-abi", "foundations-memory", "foundations-compilers", "research-diagnostics"]
---
# ASLR, DEP, CFI, stack canaries, RELRO and shadow stacks: evidence of active mitigations

## Control objective

Exploit mitigations do not remove memory-safety bugs. They raise the cost of turning one into code execution, and each is opt-in per binary, per library or per process. One module built without them weakens the whole process: a single non-ASLR DLL gives an attacker fixed addresses. Inventory every native executable and shared library that ships, including third-party and prebuilt ones, and record which mitigations are present in the file and which are active in the running process.

## Architecture and review signals

- ELF executables of type `EXEC` instead of `DYN` (not position independent), so ASLR does not randomize the main image. On Windows, images linked without `/DYNAMICBASE` or `/HIGHENTROPYVA`.
- A `GNU_STACK` program header with the `E` flag (executable stack), or PE images without `/NXCOMPAT`.
- No `__stack_chk_fail` import in a C or C++ binary that has stack buffers (missing `-fstack-protector-strong`), or MSVC builds with `/GS-`.
- No `GNU_RELRO` segment, or RELRO without `BIND_NOW` in the dynamic section (partial RELRO leaves the GOT writable).
- No `_chk` function variants such as `__memcpy_chk` in an optimized glibc build: `_FORTIFY_SOURCE` is missing or the build uses `-O0`, where it has no effect.
- Forward-edge CFI absent: no `/guard:cf` in the PE load configuration, no Clang `-fsanitize=cfi` (which needs `-flto` and `-fvisibility=hidden`), no `-fcf-protection=full` on x86-64 or `-mbranch-protection=standard` on AArch64.
- Backward-edge protection absent: PE images without `/CETCOMPAT`, or ELF files whose `.note.gnu.property` lacks the `SHSTK` feature. One unmarked library prevents shadow stack enablement for the process.

## Defensive pattern

Set hardening flags once in the toolchain or build preset and fail the build when an artifact lacks them. For GCC and Clang, the OpenSSF guide recommends `-O2`, `-D_FORTIFY_SOURCE=3`, `-D_GLIBCXX_ASSERTIONS`, `-fstack-protector-strong`, `-fstack-clash-protection`, `-fPIE -pie` (or `-fPIC -shared`), `-fcf-protection=full`, `-mbranch-protection=standard`, and the linker options `-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack`. For MSVC use `/GS`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/guard:cf`, `/guard:ehcont` and `/CETCOMPAT`. Keep `kernel.randomize_va_space=2` on Linux.

Hardware shadow stacks need the whole chain: a CPU with CET, kernel support (Linux user-space shadow stack is opt-in through `arch_prctl(ARCH_SHSTK_ENABLE)`, normally done by the C library), and every loaded object marked compatible. On Windows, user-mode Hardware-enforced Stack Protection applies to processes whose image is `/CETCOMPAT`. Record exceptions such as JIT engines with an owner and a review date.

## Verification

In CI, run `checksec --file=<binary>` on every ELF artifact and assert PIE, NX, canary, full RELRO and FORTIFY. Cross-check with `readelf -lW` (`GNU_STACK`, `GNU_RELRO`), `readelf -d` (`BIND_NOW`) and `readelf -n` (`x86 feature: IBT, SHSTK`). For PE files run `dumpbin /headers` (DLL characteristics: `Dynamic base`, `High Entropy Virtual Addresses`, `NX compatible`, `Control Flow Guard`, `CET compatible`) and `dumpbin /loadconfig`, or `winchecksec`. For running processes use `Get-ProcessMitigation -Name <exe>` on Windows and `grep x86_Thread_features /proc/<pid>/status` on Linux, where `shstk` shows an active shadow stack.

## Primary references

- [OpenSSF Compiler Options Hardening Guide for C and C++](https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html)
- [CET Shadow Stack, Linux kernel documentation](https://docs.kernel.org/arch/x86/shstk.html)
- [Clang Control Flow Integrity](https://clang.llvm.org/docs/ControlFlowIntegrity.html)
- [/guard (Enable Control Flow Guard), Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard)
- [/CETCOMPAT (CET Shadow Stack compatible), Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat)
- [Exploit protection reference, Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [checksec](https://github.com/slimm609/checksec)
