"""Evaluate the secret scanner against Gitleaks' own test fixtures."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from open_security_agent.secret_scan import scan

UPSTREAM_COMMIT = "6eaad039603a4de39fddd1cf5f727391efe9974e"  # we will fix this in the next step
UPSTREAM = "https://github.com/gitleaks/gitleaks"
GITLEAKS_BINARY = "/Users/ayushsahu/Desktop/Open Source/open-security-agent/gitleaks"  # adjust if you installed gitleaks elsewhere


def evaluate(directory):
    revision = subprocess.check_output(
        ["git", "-C", str(directory), "rev-parse", "HEAD"], text=True
    ).strip()

    fixtures_dir = directory / "testdata"
    if not fixtures_dir.exists():
        raise ValueError(f"Missing testdata folder at {fixtures_dir}")

    results = []
    for path in sorted(fixtures_dir.rglob("*")):
        # Skip directories, symlinks, and anything that isn't a regular file.
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(directory).as_posix()
        try:
            out = scan(Path(GITLEAKS_BINARY), directory, rel)
        except ValueError as e:
            results.append({"fixture": rel, "error": str(e)})
            continue
        evidence = json.loads(out["projected_export_json"])
        results.append({
            "fixture": rel,
            "rule_ids": sorted({item["RuleID"] for item in evidence}),
            "count": len(evidence),
        })

    return {
        "upstream": UPSTREAM,
        "revision": revision,
        "cases": len(results),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="path to a Gitleaks git checkout")
    parser.add_argument("--check", type=Path,
                        help="fail if result differs from published baseline")
    args = parser.parse_args()

    data = evaluate(args.checkout)

    if args.check and json.loads(args.check.read_text()) != data:
        parser.exit(1, "Benchmark differs from baseline.\n")

    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()