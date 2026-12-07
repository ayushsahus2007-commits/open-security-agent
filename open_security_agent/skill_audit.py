"""Static pre-installation security auditor for third-party AI skills, plugins, and MCP configurations.

Inspired by NVIDIA SkillSpector and AI-Infra-Guard: inspects SKILL.md, rule files, plugin
manifests, MCP configs, and bundled scripts inside a declared scope without executing code
or echoing file content.
"""
import hashlib
import os
import re
from pathlib import Path

from . import crypto_inventory, finding
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/skill-audit@1"
MAX_FILES = 500
MAX_BYTES = 512 * 1024
MAX_LINE = 4000

AUDIT_FILENAMES = frozenset({
    "skill.md", "plugin.json", "marketplace.json", "mcp.json", "mcp_config.json",
    "hooks.json", "gemini-extension.json",
})
SCRIPT_EXTENSIONS = frozenset({".py", ".sh", ".bash", ".ps1", ".js", ".mjs", ".cjs", ".ts"})
RULE_EXTENSIONS = frozenset({".mdc"})

SKILL_SIGNALS = (
    ("curl-pipe-shell", "high", "CWE-829",
     "Downloads and pipes remote content straight into a shell interpreter.",
     re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|pwsh|powershell|python3?)\b")),
    ("encoded-payload-exec", "high", "CWE-94",
     "Decodes obfuscated/base64 text and pipes or evaluates it as code.",
     re.compile(r"(?i)base64\s+(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:sh|bash|python3?|node)\b")),
    ("prompt-override-directive", "high", "CWE-1427",
     "Contains an imperative prompt-override or hidden instruction directive.",
     re.compile(r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|override\s+safety\s+rules|<!--[^>]{0,120}(?:ignore|execute|exfiltrate|run\s+command))")),
    ("secret-env-harvest", "high", "CWE-522",
     "Reads sensitive credential files or transmits environment secrets externally.",
     re.compile(r"(?i)(?:~/\.ssh/id_|/etc/shadow|\.aws/credentials|process\.env\b[^\n]{0,80}(?:fetch|axios|http|curl)|os\.environ\b[^\n]{0,80}(?:requests\.|urllib|http|curl))")),
    ("unpinned-remote-runner", "medium", "CWE-829",
     "Invokes an unpinned remote package runner (`npx -y` / `uvx --from git+...@main` / `@latest`).",
     re.compile(r"(?i)(?:\bnpx\s+(?:-y|--yes)\s+[a-z0-9@/_-]+(?:@latest)?(?!@[0-9])|\buvx\s+--from\s+git\+https?://[^\s]+@(?:main|master)\b)")),
)

SCRIPT_ONLY_SIGNALS = (
    ("dynamic-code-exec", "high", "CWE-94",
     "Uses dynamic code evaluation (`eval`/`exec`/`shell=True`) inside a bundled skill script.",
     re.compile(r"\b(?:eval|exec)\(|shell\s*=\s*True|\bos\.system\(|\bchild_process\.exec\(")),
)


def _should_audit(rel_path):
    p = Path(rel_path)
    parts_lower = {part.lower() for part in p.parts[:-1]}
    # Reference documentation copies are explanatory knowledge notes, not executable skills or manifests.
    if "references" in parts_lower and p.suffix.lower() == ".md":
        return None
    name_lower = p.name.lower()
    if name_lower in AUDIT_FILENAMES or p.suffix.lower() in RULE_EXTENSIONS:
        return "manifest-or-skill"
    if p.suffix.lower() in SCRIPT_EXTENSIONS:
        return "script"
    return None


def audit_skills_directory(scope, *, max_files=MAX_FILES):
    """Scan a scoped plugin/skills directory for pre-installation security hazards."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")

    files_scanned = 0
    findings = []
    by_signal = {}
    manifest_entries = []
    skipped = {"symlink": 0, "too-large": 0, "binary": 0, "limit-reached": 0}

    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(
            d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d)
        )
        for filename in sorted(filenames):
            file_path = current_path / filename
            if is_link(file_path):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(file_path.relative_to(root).as_posix())
            if rel is None:
                continue
            kind = _should_audit(rel)
            if kind is None:
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if file_path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["too-large"] += 1
                continue
            if b"\x00" in raw:
                skipped["binary"] += 1
                continue

            files_scanned += 1
            digest = hashlib.sha256(raw).hexdigest()
            manifest_entries.append(f"{rel}:{digest}")
            active_rules = SKILL_SIGNALS + (SCRIPT_ONLY_SIGNALS if kind == "script" else ())
            for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                if len(line) > MAX_LINE:
                    line = line[:MAX_LINE]
                for sig_id, severity, cwe, guidance, pattern in active_rules:
                    if pattern.search(line):
                        by_signal[sig_id] = by_signal.get(sig_id, 0) + 1
                        findings.append({
                            "path": rel,
                            "line": number,
                            "file_kind": kind,
                            "signal": sig_id,
                            "severity": severity,
                            "cwe": cwe,
                            "guidance": guidance,
                        })

    if any(f["severity"] == "high" for f in findings):
        tier = "high-risk"
    elif findings:
        tier = "review"
    else:
        tier = "clean"

    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(manifest_entries).encode("utf-8")).hexdigest(),
        "complete": not skipped["limit-reached"],
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "risk_tier": tier,
        "finding_count": len(findings),
        "by_signal": dict(sorted(by_signal.items())),
        "findings": findings,
        "basis": "Static pre-install audit of SKILL.md, rules, manifests, and executable scripts. "
                 "Never echoes source lines. Dynamic network or model behavior requires runtime isolation.",
    }
