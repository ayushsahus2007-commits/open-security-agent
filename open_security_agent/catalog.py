"""Index original notes by section. Preserve article identity and exact file hash."""
import hashlib
import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

from .legacy_names import ARTICLES, DOMAINS

PACKAGE = Path(__file__).resolve().parent
ROOT = PACKAGE / "_data" if (PACKAGE / "_data").is_dir() else PACKAGE.parent
STOP = set("a an as at by for from how in of on or the to with and".split())
QUESTION_WORDS = frozenset(
    "can could do does i is it me my please should tell want we what when where which would you use".split()
)
GENERIC_TERMS = frozenset(
    "actual assess assessment check control data document evidence finding report review security test tool tools validate note".split()
)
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
                lines = [x.strip() for x in paragraph.splitlines() if x.strip() and not x.startswith(("- [", "Origin in ", "|---"))]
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
    rows = db.execute("SELECT * FROM cards WHERE (? IS NULL OR domain=?) ORDER BY id",(DOMAINS.get(domain, domain), DOMAINS.get(domain, domain)))
    return [card(row) for row in rows]


def search(db, query, limit, domain=None):
    tokens = list(dict.fromkeys(terms(query)))
    if not tokens:
        return []
    expression = " AND ".join('"'+t+'"' for t in tokens)
    rows = db.execute("""SELECT c.*,excerpt,bm25(passages,0,5,1,0) AS rank FROM passages
        JOIN cards c ON c.id=passages.id WHERE passages MATCH ? AND (? IS NULL OR c.domain=?)
        ORDER BY rank,c.id,passages.rowid""", (expression, DOMAINS.get(domain, domain), DOMAINS.get(domain, domain)))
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


def read_article(data):
    """Read an article after checking the bundled body against its catalog digest."""
    path = (ROOT / data["path"]).resolve()
    if not any(path.is_relative_to(ROOT / folder) for folder in ("architecture", "knowledge")):
        raise ValueError("Article path is outside the bundled corpus")
    with path.open("rb") as file:
        raw = file.read(128 * 1024 + 1)
    if len(raw) > 128 * 1024 or hashlib.sha256(raw).hexdigest() != data["sha256"]:
        raise ValueError(f"Catalog article failed integrity check: {data['id']}")
    return raw.decode("utf-8")


@lru_cache(maxsize=64)
def article_sections(verified_text):
    """Reuse tokenized sections only after the caller has verified the current bytes."""
    lines = verified_text.splitlines()
    headings = [(i, line.lstrip("# ")) for i, line in enumerate(lines)
                if line.startswith(("# ", "## "))]
    sections = []
    for position, (index, heading) in enumerate(headings):
        end = headings[position + 1][0] if position + 1 < len(headings) else len(lines)
        paragraph = " ".join(line.strip() for line in lines[index + 1:end]
                             if line.strip() and not line.startswith(("- [", "Origin in ")))
        if paragraph:
            sections.append((index, heading, paragraph, frozenset(terms(heading + " " + paragraph))))
    if not sections and headings:
        index, heading = headings[0]
        sections.append((index, heading, "", frozenset()))
    return tuple(sections)


def cited_note(db, note_id, *, focus=()):
    """Read a bounded, hash-verified passage from a bundled article."""
    row = db.execute("SELECT * FROM cards WHERE id = ?", (ARTICLES.get(note_id, note_id),)).fetchone()
    if row is None:
        raise ValueError(f"No catalog article for {note_id}")
    data = card(row)
    focus = set(focus)
    sections = article_sections(read_article(data))
    if sections:
        index, heading, excerpt, _ = max(
            sections, key=lambda section: (len(focus.intersection(section[3])),
                                           any(word in section[1].lower() for word in
                                               ("verification", "retest", "evidence", "technical overview"))),
        )
    else:
        index, heading, excerpt = 0, data["title"], ""
    return {**data, "heading": heading, "line": index + 1, "excerpt": excerpt[:600],
            "trust": "reference-only"}


def retrieve(db, query, limit=3, domain=None):
    """Retrieve verified passages with an explicit miss or bounded lexical fallback."""
    if not 1 <= limit <= 10 or len(query) > 512:
        raise ValueError("Limit must be 1–10 and query at most 512 characters")
    tokens = list(dict.fromkeys(token for token in terms(query) if token not in QUESTION_WORDS))
    if len(tokens) > 32:
        raise ValueError("Retrieve with at most 32 distinct search terms")
    anchors = set(tokens) - GENERIC_TERMS - {"if", "have", "just", "our"}
    if not anchors:
        return {"mode": "no-match", "notes": []}
    matches = search(db, " ".join(tokens), limit, domain)
    if matches:
        return {"mode": "exact", "notes": [cited_note(db, row["id"], focus=tokens) for row in matches]}
    if len(tokens) < 3:
        return {"mode": "no-match", "notes": []}

    expression = " OR ".join('"' + token + '"' for token in tokens)
    canonical_domain = DOMAINS.get(domain, domain)
    candidates = db.execute(
        """SELECT c.id, p.heading, p.body, bm25(passages,0,5,1,0) AS rank
           FROM passages p JOIN cards c ON c.id=p.id
           WHERE passages MATCH ? AND (? IS NULL OR c.domain=?)
           ORDER BY rank,c.id,p.rowid LIMIT 240""",
        (expression, canonical_domain, canonical_domain),
    )
    minimum = max(2, (len(tokens) + 1) // 2)
    topical_minimum = min(len(anchors), max(2, len(anchors) // 2 + 1))
    best = {}
    for note_id, heading, body, rank in candidates:
        found = sorted(set(tokens).intersection((heading + " " + body).split()))
        if len(found) < minimum or len(anchors.intersection(found)) < topical_minimum:
            continue
        score = (-len(found), rank, note_id)
        if note_id not in best or score < best[note_id][0]:
            best[note_id] = (score, found)
    selected = sorted(best, key=lambda note_id: best[note_id][0])[:limit]
    notes = [dict(cited_note(db, note_id, focus=best[note_id][1]), matched_terms=best[note_id][1])
             for note_id in selected]
    return {"mode": "partial" if notes else "no-match", "notes": notes}
