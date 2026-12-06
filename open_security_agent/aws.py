"""Triage an existing IAM Access Analyzer external-access JSON export."""
import hashlib
import re

from . import finding
from .review import mapping

STATES = {"ACTIVE", "ARCHIVED", "RESOLVED"}
TOKEN = re.compile(r"[a-zA-Z0-9_.:-]{1,128}")
SOURCE = "https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/list-findings.html"


def triage_aws(raw):
    data = mapping(finding.parse(raw))
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Expected a findings array from AWS IAM Access Analyzer ListFindings")
    rows = []
    seen = set()
    for index, entry in enumerate(findings):
        row = mapping(entry)
        key = row.get("id")
        kind = row.get("resourceType")
        state = row.get("status")
        public = row.get("isPublic")
        if not isinstance(key, str) or not TOKEN.fullmatch(key) or key in seen:
            raise ValueError(f"Invalid or duplicate finding ID at /findings/{index}")
        if not isinstance(kind, str) or not kind.startswith("AWS::") or not TOKEN.fullmatch(kind):
            raise ValueError(f"Invalid resource type at /findings/{index}")
        if not isinstance(state, str) or state not in STATES or (public is not None and type(public) is not bool):
            raise ValueError(f"Invalid status or visibility at /findings/{index}")
        seen.add(key)
        rows.append({"at": f"/findings/{index}", "id": key, "resource_type": kind,
                     "analyzer_status": state, "reported_public": public,
                     "review_state": "needs-review" if state == "ACTIVE" else "historical"})
    token_names = ("nextToken", "NextToken")
    return {"format": "open_security_agent.aws/1", "source": SOURCE,
            "input_sha256": hashlib.sha256(raw).hexdigest(),
            "pagination": "more-records-indicated" if any(data.get(k) for k in token_names) else "no-token-provided",
            "candidates": rows}
