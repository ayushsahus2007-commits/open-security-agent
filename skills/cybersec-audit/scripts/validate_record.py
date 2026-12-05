"""Validate and summarize a defensive review record."""
import argparse
import json
from pathlib import Path


LEGACY_STATUS = {
    "revisada": "reviewed", "pendente": "pending", "fora-do-escopo": "out-of-scope",
    "confirmado": "confirmed", "precisa-validacao": "needs-validation", "descartado": "dismissed",
}


def records(data, field, states):
    rows = data.get(field)
    if not isinstance(rows, list):
        raise ValueError(f"{field}: expected a list")
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{field}: invalid record")
        identifier = row.get("id")
        if not isinstance(identifier, str) or not identifier.strip() or identifier in result:
            raise ValueError(f"{field}: missing or duplicate ID")
        status = row.get("status")
        if isinstance(status, str):
            status = LEGACY_STATUS.get(status, status)
        if status not in states:
            raise ValueError(f"{identifier}: invalid status")
        if not isinstance(row.get("reason"), str) or not row["reason"].strip():
            raise ValueError(f"{identifier}: missing reason")
        result[identifier] = {**row, "status": status}
    return result


def validate(data):
    if not isinstance(data, dict) or not isinstance(data.get("revision"), str) or not data["revision"].strip():
        raise ValueError("Set revision to the reviewed revision")
    surfaces = records(data, "surfaces", ("reviewed", "pending", "out-of-scope"))
    findings = records(data, "findings", ("confirmed", "needs-validation", "dismissed"))
    for identifier, row in findings.items():
        reference = row.get("surface")
        surface = surfaces.get(reference) if isinstance(reference, str) else None
        if not surface or surface["status"] == "out-of-scope":
            raise ValueError(f"{identifier}: surface missing or out of scope")
        if row["status"] == "confirmed":
            evidence = row.get("evidence")
            if surface["status"] != "reviewed" or not isinstance(evidence, str) or not evidence.strip():
                raise ValueError(f"{identifier}: confirmation requires evidence and a reviewed surface")
    reviewed = sum(row["status"] == "reviewed" for row in surfaces.values())
    eligible = sum(row["status"] != "out-of-scope" for row in surfaces.values())
    return {"reviewed": reviewed, "eligible": eligible, "findings": len(findings)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    args = parser.parse_args()
    try:
        result = validate(json.loads(args.record.read_text(encoding="utf-8")))
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
