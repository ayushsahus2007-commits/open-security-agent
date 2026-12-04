"""Run a locally installed Gitleaks binary against one file supplied on stdin."""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from . import finding
from .inputs import read_scoped

MAX_SOURCE = 256 * 1024
GITLEAKS_VERSION = "8.30.0"


def scan(binary, scope, name):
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
            "source_sha256": hashlib.sha256(source).hexdigest(), "projected_export_json": export,
            "report": finding.scan("gitleaks", export.encode())}
