"""Evaluate Kubernetes policy checks against upstream admission test labels."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from open_security_agent.review import PROFILES, audit

UPSTREAM_COMMIT = "10e6c1c6e18a2981bab6b401583650caf6b10164"
UPSTREAM = "https://github.com/kubernetes/pod-security-admission"


def evaluate(directory, suite_version="v1.35"):
    revision = subprocess.check_output(["git", "-C", str(directory), "rev-parse", "HEAD"], text=True).strip()
    if revision != UPSTREAM_COMMIT:
        raise ValueError(f"Expected {UPSTREAM_COMMIT}, got {revision}")
    if not suite_version.startswith("v1.") or not suite_version[3:].isdigit():
        raise ValueError("Use a suite version such as v1.35")
    suite = directory / "test/testdata/restricted" / suite_version
    cases = []
    for label in ("pass", "fail"):
        files = sorted((suite / label).glob("*.yaml"))
        if not files:
            raise ValueError(f"Missing upstream {label} fixtures")
        cases.extend((path, label == "fail") for path in files)
    profiles = {profile: dict.fromkeys(("tp", "tn", "fp", "fn", "unsupported"), 0) for profile in PROFILES}
    rows = []
    for path, should_flag in cases:
        # Read committed bytes rather than working-tree overrides. Never apply a fixture.
        data = subprocess.check_output(["git", "-C", str(directory), "show",
                                        f"{revision}:{path.relative_to(directory).as_posix()}"])
        obj = yaml.safe_load(data)
        # Policy fixtures may use names that a production API server rejects.
        obj["metadata"]["name"] = path.stem.replace("_", "-")
        row = {"fixture": path.relative_to(suite).as_posix(), "expected_flag": should_flag}
        for profile, counts in profiles.items():
            if obj["spec"].get("os", {}).get("name", "linux") != "linux":
                counts["unsupported"] += 1
                row[profile] = None
                continue
            flagged = sorted({o["rule"] for o in audit(json.dumps(obj).encode(), profile)["observations"]
                              if o["state"] == "review"})
            row[profile] = flagged
            key = ("t" if bool(flagged) == should_flag else "f") + ("p" if flagged else "n")
            counts[key] += 1
        rows.append(row)
    for counts in profiles.values():
        tp = counts["tp"]
        counts["precision"] = round(tp / (tp + counts["fp"]), 4) if tp + counts["fp"] else None
        counts["recall"] = round(tp / (tp + counts["fn"]), 4) if tp + counts["fn"] else None
    return {"upstream": UPSTREAM, "revision": revision, "suite": f"Restricted {suite_version}",
            "unit": "one Pod; any review observation predicts rejection", "cases": len(rows),
            "profiles": profiles, "results": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--suite", default="v1.35", help="upstream Restricted suite version (default v1.35)")
    parser.add_argument("--check", type=Path, help="fail if the measured result differs from the published baseline")
    args = parser.parse_args()
    data = evaluate(args.checkout, args.suite)
    if args.check and json.loads(args.check.read_text()) != data:
        parser.exit(1, "Benchmark differs from the published baseline. Inspect and update intentional changes.\n")
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
