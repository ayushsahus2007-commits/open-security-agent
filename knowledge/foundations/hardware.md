---
id: "foundations-hardware"
domain: "foundations"
title: "Hardware, TLB, memory protection and isolation"
source_url: "https://docs.kernel.org/admin-guide/hw-vuln/index.html"
source_version: "Linux kernel hardware vulnerabilities documentation / NIST SP 800-193 / Microsoft Kernel DMA Protection"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1421", "CWE-1326", "CWE-1189"]
owasp_ids: []
asvs_chapters: []
attack_ids: ["T1542.001", "T1542.003", "T1200"]
related_ids: ["foundations-side-channels", "foundations-computer-architecture", "binaries-binary-mitigations", "iot-ot-wireless-firmware"]
---
# Hardware, TLB, memory protection and isolation

## Control objective

Software isolation assumes the hardware behaves as its specification says. It does not always. Speculative execution leaves traces in caches, branch predictors and the TLB that leak data across privilege boundaries. DRAM cells flip when neighbouring rows are accessed repeatedly (Rowhammer). Peripherals with direct memory access (DMA) read and write RAM beneath the operating system. Firmware runs before any OS control exists. The cost is disclosure of secrets between tenants or processes, kernel compromise through a physical port, and persistence that survives reinstallation. Inventory CPU models and microcode levels, which tenants share cores, external DMA-capable ports (Thunderbolt, USB4, PCIe), the boot chain and how the TPM is used.

## Architecture and review signals

- Mitigations disabled for performance: `mitigations=off`, `nospectre_v2`, `nopti` on the kernel command line; outdated microcode.
- Untrusted code in the same address space as secrets (JavaScript, WebAssembly, eBPF) protected only by bounds checks, which speculation can bypass (Spectre variant 1, CVE-2017-5753).
- Different tenants scheduled on sibling hyperthreads with no core scheduling and SMT left on.
- IOMMU off (`intel_iommu=off`, `amd_iommu=off`), Thunderbolt security level `none`, or Kernel DMA Protection off on Windows laptops; disk encryption that unlocks with the TPM alone on a device with exposed DMA ports.
- Non-ECC memory in hosts that run untrusted workloads, or in-DRAM refresh as the only Rowhammer defence.
- Secure Boot disabled or in setup mode, test keys enrolled, a stale revocation list (`dbx`), unsigned kernel modules permitted, firmware updates without signature checks or rollback protection.
- TPM used only as a key store: disk keys sealed with no PCR policy or PIN, and no measured-boot attestation before secrets are released.

## Defensive pattern

Keep microcode and kernels current and leave the default mitigations on. Where tenants do not trust each other, disable SMT or enable core scheduling, and give the most sensitive workloads dedicated hosts. Enable the IOMMU with DMA remapping, set Thunderbolt to `user` or `secure`, and require pre-boot authentication (TPM plus PIN) for disk encryption on portable devices. Use ECC memory in servers.

Enforce UEFI Secure Boot with a current `dbx`, measure the boot chain into TPM PCRs, and seal keys to those measurements. Apply the NIST SP 800-193 model to firmware: protect it against unauthorised change, detect corruption, and recover to a known good image.

## Verification

On a Linux test host run `grep . /sys/devices/system/cpu/vulnerabilities/*`; each line should read `Not affected` or start with `Mitigation:`, never `Vulnerable`. Read `/proc/cmdline` for disabling parameters, `cat /sys/bus/thunderbolt/devices/domain0/security` for the port policy, and `dmesg | grep -i -e DMAR -e IOMMU` for remapping. `mokutil --sb-state` should print `SecureBoot enabled`, and `tpm2_pcrread sha256:7` shows the Secure Boot measurement. On Windows, `Confirm-SecureBootUEFI` should return `True`, System Information (`msinfo32`) should show Kernel DMA Protection as On, and `manage-bde -protectors -get C:` lists the key protectors in use.

## Primary references

- [Linux kernel: Hardware vulnerabilities](https://docs.kernel.org/admin-guide/hw-vuln/index.html)
- [Linux kernel: Spectre side channels](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
- [Linux kernel: Core scheduling](https://docs.kernel.org/admin-guide/hw-vuln/core-scheduling.html)
- [Linux kernel: USB4 and Thunderbolt](https://docs.kernel.org/admin-guide/thunderbolt.html)
- [Microsoft: Kernel DMA Protection](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [NIST SP 800-193: Platform Firmware Resiliency Guidelines](https://csrc.nist.gov/pubs/sp/800/193/final)
- [Google Project Zero: Exploiting the DRAM rowhammer bug to gain kernel privileges](https://googleprojectzero.blogspot.com/2015/03/exploiting-dram-rowhammer-bug-to-gain.html)
