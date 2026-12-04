"""Validate source links inside the checkout, catalog hashes and retrieval fixtures."""
import hashlib
import json
import re
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from open_security_agent.__main__ import database
from open_security_agent.catalog import catalog, search


def verify():
    for p in ROOT.rglob("*.md"):
        if any(part in (".git",".venv",".open-security-agent-runs") for part in p.relative_to(ROOT).parts):
            continue
        for link in re.findall(r"!?\[[^\]]*\]\(([^)\s]+)\)",p.read_text(encoding="utf-8")):
            target=link.split("#",1)[0]
            if target and "://" not in target and not (p.parent/target).exists():
                raise ValueError(f"Broken local link in {p.name}: {target}")
    cases=json.loads((ROOT/"evaluation/queries.json").read_text())
    with closing(database()) as db:
        rows=catalog(db)
        for note in rows:
            path=ROOT/note["path"]
            if hashlib.sha256(path.read_bytes()).hexdigest()!=note["sha256"]:
                raise ValueError(f"Rebuild the index for {note['path']}")
        for query,expected in cases:
            hits=search(db,query,3)
            got=hits[0]["id"] if hits else None
            if got!=expected:
                raise ValueError(f"Unexpected top result for {query!r}: {got}")
    print(f"Verified local Markdown links, {len(rows)} note hashes, {len(cases)} retrieval cases.")


if __name__=="__main__":
    verify()
