"""Open Security Agent — local evidence tools."""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

from . import catalog
from .aws import triage_aws
from .review import audit, compare
from .sarif import triage


def database():
    # Open the published catalog read-only; query commands never modify the checkout.
    uri = (catalog.ROOT / "assets/catalog.sqlite").as_uri()
    db = sqlite3.connect(uri + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def rebuild():
    directory = catalog.ROOT / "assets"
    fd, tmp = tempfile.mkstemp(dir=directory)
    os.close(fd)
    try:
        db = sqlite3.connect(tmp)
        try:
            catalog.build(db)
        finally:
            db.close()
        os.chmod(tmp, 0o644)
        os.replace(tmp, directory / "catalog.sqlite")
    finally:
        Path(tmp).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("index", help="rebuild the local FTS5 index")
    ls = commands.add_parser("list", help="list available articles")
    ls.add_argument("--domain")
    find = commands.add_parser("search", help="match keywords in one section")
    find.add_argument("query")
    find.add_argument("--domain")
    find.add_argument("--limit", type=int, choices=range(1,11), default=3, metavar="1..10")
    check = commands.add_parser("review", help="review a Kubernetes JSON manifest")
    check.add_argument("manifest", type=Path)
    sarif = commands.add_parser("sarif", help="triage an existing SARIF 2.1.0 report")
    sarif.add_argument("report", type=Path)
    aws = commands.add_parser("aws-findings", help="triage an existing IAM Access Analyzer JSON report")
    aws.add_argument("report", type=Path)
    diff = commands.add_parser("compare", help="compare checkpoints for the same resource")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    commands.add_parser("demo", help="run review and retest against two bundled manifests")
    args = parser.parse_args()
    if args.command == "index":
        rebuild()
        return
    if args.command in ("list", "search"):
        db = database()
        try:
            data = catalog.catalog(db,args.domain) if args.command=="list" else catalog.search(db,args.query,args.limit,args.domain)
        finally:
            db.close()
    elif args.command == "review":
        data = audit(args.manifest.read_bytes())
    elif args.command == "sarif":
        data = triage(args.report.read_bytes())
    elif args.command == "aws-findings":
        data = triage_aws(args.report.read_bytes())
    elif args.command == "compare":
        data = compare(*(json.loads(p.read_text(encoding="utf-8")) for p in (args.before,args.after)))
    else:
        old, new = [audit((catalog.ROOT/"examples"/stage/"pod.json").read_bytes()) for stage in ("before","after")]
        data = {"resource": old["resource"], "changes": [r for r in compare(old,new) if r["outcome"]!="unchanged"]}
    print(json.dumps(data, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, sqlite3.Error) as e:
        sys.exit(str(e))
