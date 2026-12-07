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
from open_security_agent.legacy_names import ARTICLES, DOMAINS


def verify():
    for p in ROOT.rglob("*.md"):
        parts = p.relative_to(ROOT).parts
        if parts[0] in {"build", "dist"} or any(part in (".git", ".venv", ".open-security-agent-runs") for part in parts):
            continue
        for link in re.findall(r"!?\[[^\]]*\]\(([^)\s]+)\)",p.read_text(encoding="utf-8")):
            target=link.split("#",1)[0]
            if target and "://" not in target and not (p.parent/target).exists():
                raise ValueError(f"Broken local link in {p.name}: {target}")
    cases=json.loads((ROOT/"evaluation/queries.json").read_text())
    with closing(database()) as db:
        rows=catalog(db)
        ids = {note["id"] for note in rows}
        domains = {note["domain"] for note in rows}
        if not set(ARTICLES.values()) <= ids or not set(DOMAINS.values()) <= domains:
            raise ValueError("A historical catalog alias has no canonical target")
        if ids.intersection(ARTICLES) or domains.intersection(DOMAINS):
            raise ValueError("Historical catalog labels must not be published as canonical names")
        for note in rows:
            if note["language"] != "en":
                raise ValueError(f"Catalog article language must be English: {note['path']}")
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
