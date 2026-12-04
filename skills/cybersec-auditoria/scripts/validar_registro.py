"""Valida e contabiliza um registro de revisão defensiva."""
import argparse
import json
from pathlib import Path


def records(data, field, states):
    rows = data.get(field)
    if not isinstance(rows, list):
        raise ValueError(f"{field}: use uma lista")
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{field}: registro inválido")
        identifier = row.get("id")
        if not isinstance(identifier, str) or not identifier.strip() or identifier in result:
            raise ValueError(f"{field}: ID ausente ou duplicado")
        if row.get("status") not in states:
            raise ValueError(f"{identifier}: estado inválido")
        if not isinstance(row.get("reason"), str) or not row["reason"].strip():
            raise ValueError(f"{identifier}: justificativa ausente")
        result[identifier] = row
    return result


def validate(data):
    if not isinstance(data, dict) or not isinstance(data.get("revision"), str) or not data["revision"].strip():
        raise ValueError("Informe revision com a revisão avaliada")
    surfaces = records(data, "surfaces", ("revisada", "pendente", "fora-do-escopo"))
    findings = records(data, "findings", ("confirmado", "precisa-validacao", "descartado"))
    for identifier, row in findings.items():
        reference = row.get("surface")
        surface = surfaces.get(reference) if isinstance(reference, str) else None
        if not surface or surface["status"] == "fora-do-escopo":
            raise ValueError(f"{identifier}: superfície ausente ou fora do escopo")
        if row["status"] == "confirmado":
            evidence = row.get("evidence")
            if surface["status"] != "revisada" or not isinstance(evidence, str) or not evidence.strip():
                raise ValueError(f"{identifier}: confirmação exige evidência e superfície revisada")
    reviewed = sum(row["status"] == "revisada" for row in surfaces.values())
    eligible = sum(row["status"] != "fora-do-escopo" for row in surfaces.values())
    return {"revisadas": reviewed, "elegiveis": eligible, "achados": len(findings)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registro", type=Path)
    args = parser.parse_args()
    try:
        result = validate(json.loads(args.registro.read_text(encoding="utf-8")))
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
