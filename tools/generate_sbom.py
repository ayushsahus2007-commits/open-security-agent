"""Print a CycloneDX 1.6 SBOM for the built package: the package, its files and its optional dependencies."""
import hashlib
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    name, version = project["name"], project["version"]
    ref = f"pkg:pypi/{name}@{version}"
    dist = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    files = [{"type": "file", "name": path.name,
              "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(path.read_bytes()).hexdigest()}]}
             for path in sorted(dist.glob(f"{name.replace('-', '_')}-{version}*"))] if dist else []
    optional = [{"type": "library", "name": spec.split(">")[0].split("=")[0].split("<")[0], "scope": "optional",
                 "bom-ref": f"optional:{extra}", "properties": [{"name": "requirement", "value": spec}, {"name": "extra", "value": extra}]}
                for extra, specs in sorted(project.get("optional-dependencies", {}).items()) for spec in specs]
    print(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {
            "type": "application", "bom-ref": ref, "name": name, "version": version, "purl": ref,
            "description": project["description"], "licenses": [{"license": {"id": project["license"]}}],
            "authors": [{"name": author["name"]} for author in project.get("authors", [])], "components": files}},
        "components": optional,
        "dependencies": [{"ref": ref, "dependsOn": []}],
    }, indent=2))


if __name__ == "__main__":
    main()
