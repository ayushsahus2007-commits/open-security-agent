---
id: "binaries-binary-formats-abi"
domain: "binaries"
title: "ELF, PE, Mach-O and ABI boundaries"
source_url: "https://gabi.xinuos.com/"
source_version: "System V gABI (ELF) / Microsoft PE Format / x86-64 psABI / Microsoft x64 calling convention / ld.so(8) / ATT&CK v19"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-125", "CWE-190", "CWE-130", "CWE-427"]
owasp_ids: ["A08:2025", "A05:2025"]
asvs_chapters: ["V5", "V15"]
attack_ids: ["T1574.001", "T1574.006"]
related_ids: ["binaries-binary-mitigations", "foundations-compilers", "foundations-memory", "foundations-computer-architecture"]
---
# ELF, PE, Mach-O and ABI boundaries

## Control objective

Executable formats are untrusted input for any program that parses them (loaders, scanners, unpackers, signing tools) and a contract for any program that links against them. Parsers that trust offsets, counts and sizes from headers read or write out of bounds. Loaders and foreign-function calls that assume agreement on search paths, calling convention and data layout load the wrong code or corrupt the stack. Inventory every component that parses ELF, PE or Mach-O files, every library search path, and every FFI or plugin boundary.

## Architecture and review signals

- ELF parsers that use `e_phoff`, `e_shoff`, `e_phnum`, `e_shnum`, `sh_offset`, `sh_size` or `p_filesz` without checking each against the file length, or that add offset and size in a type that can wrap. Section headers can disagree with the program headers the kernel actually maps.
- PE parsers that trust `SizeOfImage`, `NumberOfSections`, `SizeOfRawData` versus `VirtualSize`, data directory RVAs (import, export, relocation, TLS, load configuration) or the certificate table offset without bounds checks.
- Mach-O parsers that walk load commands by `cmdsize` without a minimum size and a total bound from `sizeofcmds`.
- ELF dynamic sections with `DT_RPATH` or `DT_RUNPATH` entries that are relative, empty, world-writable or built from `$ORIGIN` in a privileged binary.
- Windows programs that call `LoadLibrary` with a bare file name, so the DLL search order decides which file loads, and install directories writable by standard users.
- FFI declarations that do not match the callee: wrong calling convention, struct packing or `long` width (64-bit on LP64 Linux and macOS, 32-bit on LLP64 Windows).

## Defensive pattern

Parse with a maintained library rather than ad hoc struct casts, and validate before use: compute every offset plus size with overflow checks and require it to lie inside the file, cap every count, and check every string table index for a terminator inside its table. Run parsers of untrusted binaries in a low-privilege process and fuzz them with sanitizers enabled.

For loading, use absolute paths or `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and `LoadLibraryEx` with explicit search flags on Windows, replace `DT_RPATH` with fixed system paths on Linux, and keep library directories writable only by administrators. At ABI boundaries, generate bindings from headers instead of writing them by hand and pin the convention explicitly: System V x86-64 passes integer arguments in `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`, while Microsoft x64 uses `rcx`, `rdx`, `r8`, `r9` plus 32 bytes of shadow space.

## Verification

Inspect built artifacts in a test environment: `readelf -lW` and `readelf -d` (segments, `RPATH`, `RUNPATH`, `NEEDED`), `objdump -p`, `dumpbin /headers /imports /loadconfig`, and `otool -l` for load commands. Do not run `ldd` on untrusted files, because it may execute code. Feed the parser a corpus with truncated files, zero and maximum counts, offsets past end of file and overlapping sections; the expected result is a clean error with no AddressSanitizer report.

## Primary references

- [System V Application Binary Interface (gABI), ELF](https://gabi.xinuos.com/)
- [elf(5), Linux manual page](https://man7.org/linux/man-pages/man5/elf.5.html)
- [PE Format, Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [x86-64 psABI](https://gitlab.com/x86-psABIs/x86-64-ABI)
- [x64 calling convention, Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention)
- [ld.so(8), Linux manual page](https://man7.org/linux/man-pages/man8/ld.so.8.html)
- [Dynamic-link library search order, Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
