---
id: "foundations-computer-architecture"
domain: "foundations"
title: "Computer architecture and execution boundaries"
source_url: "https://docs.riscv.org/reference/isa/priv/priv-index.html"
source_version: "RISC-V Privileged Architecture / Linux kernel documentation / RFC 9334"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-693", "CWE-367", "CWE-250"]
owasp_ids: []
asvs_chapters: []
attack_ids: ["T1068", "T1611"]
related_ids: ["foundations-hardware", "binaries-binary-mitigations", "foundations-operating-systems", "containers-container-escape-runtime-hardening"]
---
# Computer architecture and execution boundaries

## Control objective

Isolation between user code, kernel, hypervisor and enclave is enforced by the processor through privilege levels (x86 rings, Arm exception levels, RISC-V M, S and U modes), page-table permissions and control-flow features. When software leaves these unused or crosses a boundary carelessly, a memory bug in one domain becomes code execution in a more privileged one. Inventory each execution boundary (user to kernel, guest to host, normal to secure world, enclave to host), the protections the CPU offers at it, and which are enabled on the deployed kernel and binaries.

## Architecture and review signals

- Writable and executable memory: `mmap` or `mprotect` with `PROT_WRITE|PROT_EXEC`, `VirtualAlloc` with `PAGE_EXECUTE_READWRITE`, JIT regions never switched to read-execute.
- Kernel command lines that switch protections off: `nosmep`, `nosmap`, `nokaslr`, `nopti`.
- Binaries built without control-flow protection the hardware supports: no IBT or shadow stack marking on x86 (`-fcf-protection`), no BTI or pointer authentication on AArch64 (`-mbranch-protection`).
- System call, hypercall or secure-monitor handlers that dereference caller-supplied pointers directly, or read the same user value twice (double fetch) and validate only the first read.
- Device emulation and passthrough: host code parsing guest-controlled structures, shared memory rings without bounds checks, passthrough devices without an IOMMU.
- Confidential computing (SGX, SEV-SNP, TDX, TrustZone) that releases secrets before appraising attestation evidence, skips the measurement, debug-flag or TCB-version checks, or trusts host-supplied data inside the enclave.
- Parsing done in a more privileged domain than it needs: kernel modules, drivers or hypervisor code decoding complex untrusted formats.

## Defensive pattern

Enforce W^X for every mapping. Keep supervisor-mode execution and access prevention (SMEP and SMAP on x86, PXN and PAN on Arm), kernel address randomisation and page-table isolation enabled. Compile with CET or with BTI and pointer authentication, and use Arm memory tagging where available.

At every boundary, copy each argument once into private memory, validate the copy, and use only the copy. Move parsers to the least privileged domain that can do the work. For attestation, follow the RFC 9334 roles: a verifier appraises evidence against reference values, and the relying party releases keys only after a result that confirms the expected measurement, a non-debug configuration, a minimum TCB version and a fresh challenge.

## Verification

On a Linux test host, read `/proc/cmdline` for disabling parameters and check `grep -o -w -E 'smep|smap' /proc/cpuinfo`. Run `readelf -n <bin>` and look for `IBT`, `SHSTK`, `BTI` or `PAC` in the GNU property note. Search `/proc/<pid>/maps` for `rwx` mappings in long-running services. For boundary handlers, write tests that pass invalid, kernel-range and concurrently modified pointers and expect a clean error. For attestation, present fixtures with a debug-enabled report, an outdated TCB, a wrong measurement and a replayed report; each must be refused before any secret is released.

## Primary references

- [RISC-V Privileged Architecture specification](https://docs.riscv.org/reference/isa/priv/priv-index.html)
- [Linux kernel command-line parameters](https://docs.kernel.org/admin-guide/kernel-parameters.html)
- [Linux kernel: Control-flow Enforcement Technology (CET) Shadow Stack](https://docs.kernel.org/arch/x86/shstk.html)
- [Linux kernel: Pointer authentication in AArch64 Linux](https://docs.kernel.org/arch/arm64/pointer-authentication.html)
- [Linux kernel: Memory Tagging Extension (MTE) in AArch64 Linux](https://docs.kernel.org/arch/arm64/memory-tagging-extension.html)
- [RFC 9334: Remote ATtestation procedureS (RATS) Architecture](https://www.rfc-editor.org/rfc/rfc9334.html)
