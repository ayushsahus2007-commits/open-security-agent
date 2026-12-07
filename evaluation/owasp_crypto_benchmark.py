"""Measure offline inventory signals on the OWASP BenchmarkJava 1.2 crypto and hash cases."""
import argparse
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from open_security_agent.crypto_inventory import inventory

REVISION = "cf1a3e951c25e07dee587d5d6f5474f22f81928c"
SIGNALS = {"crypto": {"DES", "RC4", "Blowfish", "ECB mode"}, "hash": {"MD5", "SHA-1"}}


def blob(directory, path):
    # Read the pinned Git object. A local edit cannot change the scored input.
    return subprocess.check_output(["git", "-C", str(directory), "cat-file", "blob", f"{REVISION}:{path}"])


def ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def evaluate(directory):
    labels = blob(directory, "expectedresults-1.2.csv")
    rows = csv.reader(io.StringIO(labels.decode("utf-8-sig")))
    next(rows)
    counts = {name: dict.fromkeys(("tp", "fp", "tn", "fn"), 0) for name in SIGNALS}
    disagreements = []
    seen = set()
    for name, category, truth, cwe in rows:
        if category not in SIGNALS:
            continue
        if (not re.fullmatch(r"BenchmarkTest[0-9]{5}", name) or name in seen or truth not in ("true", "false")
                or cwe != {"crypto": "327", "hash": "328"}[category]):
            raise ValueError("Invalid case in pinned label file")
        seen.add(name)
        raw = blob(directory, f"src/main/java/org/owasp/benchmark/testcode/{name}.java")
        observations = inventory(raw, name + ".java", ignore_comments=True)
        present = bool(SIGNALS[category].intersection(observations["by_algorithm"]))
        actual = truth == "true"
        outcome = ("t" if actual == present else "f") + ("p" if present else "n")
        counts[category][outcome] += 1
        if present != actual:
            disagreements.append({"case": name, "category": category, "outcome": outcome})
    if len(seen) != 482:
        raise ValueError("Expected all 482 cases from the pinned suite")
    for row in counts.values():
        row["precision"] = ratio(row["tp"], row["tp"] + row["fp"])
        row["recall"] = ratio(row["tp"], row["tp"] + row["fn"])
    return {"upstream": "https://github.com/OWASP-Benchmark/BenchmarkJava", "revision": REVISION,
            "labels_sha256": hashlib.sha256(labels).hexdigest(), "unit": "one Java test source",
            "cases": len(seen), "positive_signals": {k: sorted(v) for k, v in SIGNALS.items()},
            "categories": counts, "disagreements": disagreements,
            "basis": "One-file algorithm inventory, comments excluded. Measures candidate selection against upstream "
                     "labels. No Java code was executed. Provider behavior and data flow are outside this detector."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--check", type=Path, help="fail when the recorded results differ")
    args = parser.parse_args()
    result = evaluate(args.checkout)
    if args.check and result != json.loads(args.check.read_bytes()):
        raise SystemExit("Benchmark results differ from the recorded run")
    print(json.dumps(result, indent=2))
