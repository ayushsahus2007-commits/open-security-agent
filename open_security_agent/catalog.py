"""Index original notes by section. Preserve article identity and exact file hash."""
import hashlib
import json
import re
import unicodedata
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
ROOT = PACKAGE / "_data" if (PACKAGE / "_data").is_dir() else PACKAGE.parent
STOP = set("a as ao aos com da das de do dos e em na nas no nos o os para por um uma the in of for and to how como".split())
ALIASES = {"cookies": "cookie", "sessions": "session", "sessoes": "session", "sessao": "session",
           "tenants": "tenant", "k8s": "kubernetes", "arquitetura": "architecture", "fronteiras": "boundaries",
           "custodia": "custody"}


def terms(text):
    text = unicodedata.normalize("NFKD", text.casefold()).encode("ascii", "ignore").decode()
    return [ALIASES.get(t, t) for t in re.findall(r"[a-z0-9]+", text) if len(t) > 1 and t not in STOP]


def build(db):
    db.execute("CREATE TABLE cards(id TEXT PRIMARY KEY, domain TEXT,title TEXT, path TEXT, source TEXT, source_version TEXT, review_status TEXT, sha256 TEXT, language TEXT, cwe_ids TEXT)")
    db.execute("CREATE VIRTUAL TABLE passages USING fts5(id UNINDEXED, heading, body, excerpt UNINDEXED)")
    for folder in ("knowledge", "architecture"):
        for path in sorted((ROOT / folder).rglob("*.md")):
            raw = path.read_bytes()
            body = raw.decode("utf-8")
            fields = {}
            if body.startswith("---\n"):
                _, header, body = body.split("---\n", 2)
                for key, value in re.findall(r"^(\w+): (.+)$", header, re.M):
                    fields[key] = json.loads(value)
            title = re.search(r"^# (.+)$", body, re.M)[1]
            domain = fields.get("domain", path.parent.name)
            pathstr = path.relative_to(ROOT).as_posix()
            slug = fields.get("id", domain + "-" + path.stem)
            urls = re.findall(r"\]\((https?://[^)]+)\)", body)
            source = fields.get("source_url") or (urls[0] if urls else "project design")
            db.execute("INSERT INTO cards VALUES(?,?,?,?,?,?,?,?,?,?)", (slug,domain,title,pathstr,source,
                       fields.get("source_version"),fields.get("review_status","project editorial"),hashlib.sha256(raw).hexdigest(),
                       fields.get("language", "en"), json.dumps(fields.get("cwe_ids", []))))
            for section in re.split(r"^## ", body, flags=re.M):
                heading, _, paragraph = section.partition("\n")
                lines = [x.strip() for x in paragraph.splitlines() if x.strip() and not x.startswith(("- [","Origem no","|---"))]
                if not lines:
                    continue
                phrase = " ".join(lines)
                db.execute("INSERT INTO passages VALUES(?,?,?,?)", (slug," ".join(terms(title+" "+slug+" "+heading+" "+" ".join(fields.get("cwe_ids", [])))),
                           " ".join(terms(phrase)),phrase))
    db.commit()


def card(row):
    data = dict(row)
    data["cwe_ids"] = json.loads(data["cwe_ids"])
    return data


def catalog(db, domain=None):
    rows = db.execute("SELECT * FROM cards WHERE (? IS NULL OR domain=?) ORDER BY id",(domain,domain))
    return [card(row) for row in rows]


def search(db, query, limit, domain=None):
    tokens = list(dict.fromkeys(terms(query)))
    if not tokens:
        return []
    expression = " AND ".join('"'+t+'"' for t in tokens)
    rows = db.execute("""SELECT c.*,excerpt,bm25(passages,0,5,1,0) AS rank FROM passages
        JOIN cards c ON c.id=passages.id WHERE passages MATCH ? AND (? IS NULL OR c.domain=?)
        ORDER BY rank,c.id,passages.rowid""", (expression,domain,domain))
    hits, seen = [], set()
    for row in rows:
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        hit = card(row)
        del hit["rank"]
        hit["excerpt"] = hit["excerpt"][:360]
        hits.append(hit)
        if len(hits) == limit:
            break
    return hits
