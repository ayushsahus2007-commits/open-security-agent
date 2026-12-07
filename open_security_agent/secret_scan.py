"""Run a locally installed Gitleaks binary against one file supplied on stdin."""
import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path

from . import finding
from .inputs import read_scoped

MAX_SOURCE = 256 * 1024
MAX_BINARY = 64 * 1024 * 1024
GITLEAKS_VERSION = "8.30.0"
UNVERIFIED_BUILD = "unverified"

# SHA-256 digests of the `gitleaks` / `gitleaks.exe` executables inside the official
# Gitleaks 8.30.0 release archives, mapped to the platform label of the archive name
# (gitleaks_8.30.0_<label>.tar.gz or .zip).
# Derived by downloading every archive and gitleaks_8.30.0_checksums.txt from
# https://github.com/gitleaks/gitleaks/releases/tag/v8.30.0, checking each archive
# against the checksums file, and hashing the executable member without running it.
# These are digests of the extracted executables, not of the archives.
GITLEAKS_EXECUTABLE_SHA256 = {
    "095bc4be1624239f52ebb90ff91668d1d3e78e0f8c5286e2d981887905c27561": "darwin_arm64",
    "f478677e8858ec3129153dec6e3f8dab5b5f674c120245e7878f89582444d06f": "darwin_x64",
    "3957ad3e168b6633307c1d8ea43bffa17557f825027504b13b574899212e635a": "linux_arm64",
    "1b38c050bed46262a7b95f0c2b305f21c937a3ec4d744d21461870b16eaa40a4": "linux_armv6",
    "a75ef0cebf1a822ea697d98e075ca7eb0f37f27b20a9e8c4028c7e0085cc9bda": "linux_armv7",
    "3f58d105f9b04fc6f5460730a4e8eed5c6989eb66e0d6b097d38e07838c4efad": "linux_x32",
    "8b6fd684fcd5b4ebe39b68abb072ce59e1063ce7ed4abd556157697845f1f088": "linux_x64",
    "295f7d6eaf8e2a29dc7a1fef4381fafd7bedd04205f930a6a0b537e9b6daed40": "windows_armv6",
    "bdc437d16dae954877fba203b6baf0e133f890097d05ef7a6c003a046f18fc46": "windows_armv7",
    "903772d68599baf6f4fe894d819c240b7a30aee83058624bc0ed0b0ebb69036b": "windows_x32",
    "9d08e3f5cfb35a98f230b97bcda24f8d3fc66363c91868ffc98dac0afebdcb72": "windows_x64",
}


def binary_sha256(binary):
    """Hash a regular file of at most MAX_BINARY bytes without executing it."""
    refusal = "The Gitleaks executable must be a regular file of at most 64 MiB"
    try:
        if not stat.S_ISREG(os.stat(binary).st_mode):
            raise ValueError(refusal)
        with open(binary, "rb") as handle:
            status = os.fstat(handle.fileno())
            if not stat.S_ISREG(status.st_mode) or status.st_size > MAX_BINARY:
                raise ValueError(refusal)
            content = handle.read(MAX_BINARY + 1)
    except OSError as error:
        raise ValueError(refusal) from error
    if len(content) > MAX_BINARY:
        raise ValueError(refusal)
    return hashlib.sha256(content).hexdigest()


def scanner_build(digest, allow_unverified_binary):
    if allow_unverified_binary:
        return UNVERIFIED_BUILD
    build = GITLEAKS_EXECUTABLE_SHA256.get(digest)
    if build is None:
        raise ValueError(
            f"The supplied executable (SHA-256 {digest}) is not an official Gitleaks {GITLEAKS_VERSION} "
            f"release build. Install the official Gitleaks {GITLEAKS_VERSION} release from "
            f"https://github.com/gitleaks/gitleaks/releases/tag/v{GITLEAKS_VERSION}")
    return build


def scan(binary, scope, name, *, allow_unverified_binary=False):
    """Scan one scoped file with Gitleaks and return the projected report.

    The executable runs only when its SHA-256 is one of GITLEAKS_EXECUTABLE_SHA256.
    Pass allow_unverified_binary=True to run a Gitleaks 8.30.0 you built yourself:
    the digest check is skipped and the report carries scanner_build "unverified".
    """
    if not binary.is_absolute():
        raise ValueError("Supply the absolute path to a trusted Gitleaks executable")
    location = finding.relative_location(name)
    if location is None:
        raise ValueError("Use a supported relative source path")
    source = read_scoped(scope, name)
    if len(source) > MAX_SOURCE or b"\x00" in source:
        raise ValueError("Gitleaks accepts one text file of at most 256 KiB")
    with tempfile.TemporaryDirectory(prefix="osa-gitleaks-") as tmp:
        try:
            digest = binary_sha256(binary)
            build = scanner_build(digest, allow_unverified_binary)
            version = subprocess.run([binary, "version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     cwd=tmp, env={}, timeout=5, check=True).stdout.decode().strip()
            if version != GITLEAKS_VERSION:
                raise ValueError(f"Use Gitleaks {GITLEAKS_VERSION} for reproducible output")
            result = subprocess.run(
                [binary, "stdin", "--redact=100", "--no-banner", "--ignore-gitleaks-allow",
                 "--max-decode-depth=0", "--max-archive-depth=0", "--exit-code=10",
                 "--report-format=json", "--report-path=report.json"],
                input=source, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp, env={}, timeout=30,
            )
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            raise ValueError("Gitleaks did not complete") from error
        if result.returncode not in (0, 10):
            raise ValueError(f"Gitleaks exited with status {result.returncode}")
        report = finding.array_at(finding.parse(read_scoped(Path(tmp), "report.json")))
        if bool(report) != (result.returncode == 10):
            raise ValueError("Gitleaks exit status disagrees with its report")

    evidence = [{"RuleID": finding.token(item.get("RuleID")), "File": location,
                 "StartLine": finding.line_number(item.get("StartLine"))}
                for item in map(finding.object_at, report)]
    export = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
    return {"format": "open_security_agent.secret_scan/1", "scanner_version": version,
            "scanner_sha256": digest, "scanner_build": build,
            "source_sha256": hashlib.sha256(source).hexdigest(), "projected_export_json": export,
            "report": finding.scan("gitleaks", export.encode())}
