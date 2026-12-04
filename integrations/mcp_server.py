"""Expose the packaged catalog over MCP stdio. Start with the environment that has mcp installed."""
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.resources import TextResource
from open_security_agent.__main__ import database
from open_security_agent.catalog import catalog, search

app = FastMCP("open-security-agent-knowledge")


@app.tool()
def find_notes(query: str, domain: str | None = None, limit: int = 3) -> list[dict]:
    """Return up to ten distinct notes with a bounded excerpt and source. Empty means no section matched."""
    if not (1 <= limit <= 10) or len(query) > 512:
        raise ValueError("Limit must be 1–10 and query at most 512 characters")
    with closing(database()) as db:
        return search(db, query, limit, domain)


@app.tool()
def list_domains() -> list[dict]:
    """List topic identifiers and article counts."""
    with closing(database()) as db:
        return [dict(r) for r in db.execute("SELECT domain,COUNT(*) AS notes FROM cards GROUP BY domain ORDER BY domain")]


def register_resources():
    import hashlib
    with closing(database()) as db:
        notes = catalog(db)
    for note in notes:
        path = (ROOT / note["path"]).resolve()
        if not any(path.is_relative_to(ROOT / d) for d in ("knowledge","architecture")):
            raise ValueError("Invalid article path")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != note["sha256"]:
            raise ValueError(f"Index differs from {note['path']}. Run python -m open_security_agent index.")
        app.add_resource(TextResource(uri="open-security-agent://notes/"+note["id"], name=note["title"],
                                      description=note["path"], mime_type="text/markdown", text=raw.decode("utf-8")))


if __name__ == "__main__":
    register_resources()
    app.run(transport="stdio")
