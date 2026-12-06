"""Open Security Agent — local evidence tools."""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from . import assessment, catalog, coverage, crypto_inventory, finding, installer, secret_scan, telemetry
from .inputs import read_bounded, read_scoped
from .aws import triage_aws
from .review import PROFILES, audit, compare, retest_manifests
from .replay import demo as replay_demo
from .sarif import triage


def database():
    # Open the published catalog read-only; query commands never modify the checkout.
    uri = (catalog.ROOT / "assets/catalog.sqlite").as_uri()
    db = sqlite3.connect(uri + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def rebuild():
    if catalog.ROOT == catalog.PACKAGE / "_data":
        raise ValueError("Rebuild the catalog from a source checkout")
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
    context = commands.add_parser("retrieve", help="retrieve cited context for a security question")
    context.add_argument("query")
    context.add_argument("--domain")
    context.add_argument("--limit", type=int, choices=range(1, 11), default=3, metavar="1..10")
    check = commands.add_parser("review", help="review a Kubernetes JSON manifest")
    check.add_argument("manifest", type=Path)
    check.add_argument("--profile", choices=PROFILES, default="legacy")
    policy = commands.add_parser("retest-manifests", help="evaluate two Linux workload declarations")
    policy.add_argument("before")
    policy.add_argument("after")
    policy.add_argument("--scope", type=Path, required=True)
    sarif = commands.add_parser("sarif", help="triage an existing SARIF 2.1.0 report")
    sarif.add_argument("report", type=Path)
    aws = commands.add_parser("aws-findings", help="triage an existing IAM Access Analyzer JSON report")
    aws.add_argument("report", type=Path)
    diff = commands.add_parser("compare", help="compare checkpoints for the same resource")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    scan = commands.add_parser("scan", help="normalize a previously exported scanner report")
    scan.add_argument("tool", choices=sorted(finding.TOOLS))
    scan.add_argument("report")
    scan.add_argument("--scope", type=Path, required=True)
    scan.add_argument("--format", choices=("json", "sarif"), default="json")
    secrets = commands.add_parser("scan-secrets", help="run local Gitleaks on a scoped text file")
    secrets.add_argument("source")
    secrets.add_argument("--scope", type=Path, required=True)
    secrets.add_argument("--gitleaks", type=Path, required=True)
    secrets.add_argument("--format", choices=("json", "sarif"), default="json")
    verify = commands.add_parser("verify", help="verify normalized evidence against its source export")
    verify.add_argument("report")
    verify.add_argument("original")
    verify.add_argument("--scope", type=Path, required=True)
    evidence_diff = commands.add_parser("compare-findings", help="compare normalized scanner evidence")
    evidence_diff.add_argument("before")
    evidence_diff.add_argument("after")
    evidence_diff.add_argument("--scope", type=Path, required=True)
    retest = commands.add_parser("retest", help="record reviewer-supplied regression results")
    retest.add_argument("before")
    retest.add_argument("after")
    retest.add_argument("finding_id")
    retest.add_argument("--scope", type=Path, required=True)
    for stage in ("before", "after"):
        retest.add_argument(f"--{stage}-result", required=True, choices=("pass", "fail", "skipped"))
    ledger = commands.add_parser("coverage", help="describe capabilities or summarize a declared review ledger")
    ledger.add_argument("ledger", nargs="?")
    ledger.add_argument("--scope", type=Path)
    plan = commands.add_parser("assessment-plan", help="plan a security review from an owner-supplied inventory")
    plan.add_argument("inventory")
    plan.add_argument("--scope", type=Path, required=True)
    proof = commands.add_parser("verify-assessment", help="check assessment evidence document hashes and JSON pointers")
    proof.add_argument("inventory")
    proof.add_argument("--artifact", action="append", default=[], help="relative JSON file, repeat for up to eight")
    proof.add_argument("--scope", type=Path, required=True)
    alerts = commands.add_parser("telemetry-summary", help="summarize a scoped Wazuh or Suricata alert export")
    alerts.add_argument("source", choices=telemetry.SOURCES)
    alerts.add_argument("report")
    alerts.add_argument("--scope", type=Path, required=True)
    crypto = commands.add_parser("crypto-inventory", help="list cryptographic algorithm names in a scoped text file")
    crypto.add_argument("source")
    crypto.add_argument("--scope", type=Path, required=True)
    inst = commands.add_parser("install", help="install Open Security Agent plugin files into a project")
    inst.add_argument("--client", choices=installer.SUPPORTED_CLIENTS, default="all")
    inst.add_argument("--project", type=Path, default=Path.cwd())
    inst.add_argument("--force", action="store_true", help="overwrite differing existing plugin files")
    commands.add_parser("replay-demo", help="replay bundled synthetic security telemetry")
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
    elif args.command == "retrieve":
        with closing(database()) as db:
            data = catalog.retrieve(db, args.query, args.limit, args.domain)
    elif args.command == "scan":
        data = finding.scan(args.tool, read_scoped(args.scope, args.report))
        if args.format == "sarif":
            data = finding.sarif(data)
    elif args.command == "scan-secrets":
        data = secret_scan.scan(args.gitleaks, args.scope, args.source)
        if args.format == "sarif":
            data = finding.sarif(data["report"])
    elif args.command == "verify":
        data = finding.verify(finding.parse(read_scoped(args.scope, args.report)),
                              read_scoped(args.scope, args.original))
    elif args.command in ("compare-findings", "retest"):
        before = finding.parse(read_scoped(args.scope, args.before))
        after = finding.parse(read_scoped(args.scope, args.after))
        if args.command == "retest":
            data = finding.retest(before, after, args.finding_id, args.before_result, args.after_result)
        else:
            data = finding.compare_reports(before, after)
    elif args.command == "coverage":
        if args.ledger is None:
            data = coverage.capabilities()
        else:
            if args.scope is None:
                parser.error("coverage requires --scope when a ledger is supplied")
            data = coverage.assess(finding.parse(read_scoped(args.scope, args.ledger)))
    elif args.command == "assessment-plan":
        with closing(database()) as db:
            data = assessment.plan(db, read_scoped(args.scope, args.inventory))
    elif args.command == "verify-assessment":
        if len(args.artifact) > assessment.MAX_ARTIFACTS:
            parser.error("Supply at most eight evidence documents")
        artifacts = [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES) for name in args.artifact]
        data = assessment.verify_evidence(read_scoped(args.scope, args.inventory), artifacts)
    elif args.command == "telemetry-summary":
        data = telemetry.summarize(args.source, read_scoped(args.scope, args.report, limit=telemetry.MAX_BYTES))
    elif args.command == "crypto-inventory":
        data = crypto_inventory.inventory(
            read_scoped(args.scope, args.source, limit=crypto_inventory.MAX_BYTES), args.source)
    elif args.command == "install":
        data = installer.install_plugin(args.client, args.project, args.force)
    elif args.command == "replay-demo":
        data = replay_demo()
    elif args.command == "review":
        data = audit(read_bounded(args.manifest), args.profile)
    elif args.command == "retest-manifests":
        data = retest_manifests(*(read_scoped(args.scope, name) for name in (args.before, args.after)))
    elif args.command == "sarif":
        data = triage(read_bounded(args.report))
    elif args.command == "aws-findings":
        data = triage_aws(read_bounded(args.report))
    elif args.command == "compare":
        data = compare(*(finding.parse(read_bounded(p)) for p in (args.before, args.after)))
    else:
        old, new = [audit((catalog.ROOT/"examples"/stage/"pod.json").read_bytes()) for stage in ("before","after")]
        data = {"resource": old["resource"], "changes": [r for r in compare(old,new) if r["outcome"]!="unchanged"]}
    print(json.dumps(data, indent=2, ensure_ascii=False))


def entrypoint():
    # Agents capture output through a pipe. On Windows that pipe defaults to a legacy
    # code page, which cannot encode some characters in the catalog.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        main()
    except (OSError, ValueError, RecursionError, sqlite3.Error) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    entrypoint()
