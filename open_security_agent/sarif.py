"""Triage local SARIF 2.1.0 reports. Never follow an artifact URI."""
import hashlib
import re
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from . import finding
from .review import mapping

LEVEL = re.compile(r"(?:none|note|warning|error)\Z")
TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.:/+()-]{0,99}\Z")


def label(value, pattern):
    """Echo a scanner-supplied label only when it is a short identifier, never free text."""
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def array(obj, key):
    value = mapping(obj).get(key, [])
    if not isinstance(value, list):
        raise ValueError(f"Expected an array for {key}")
    return value


def location(result, run):
    spots = array(result, "locations")
    if not spots:
        return None, None
    physical = mapping(mapping(spots[0]).get("physicalLocation", {}))
    artifact = mapping(physical.get("artifactLocation", {}))
    index = artifact.get("index")
    if "uri" not in artifact and type(index) is int:
        artifacts = array(run, "artifacts")
        if 0 <= index < len(artifacts):
            artifact = mapping(mapping(artifacts[index]).get("location", {}))
    raw = artifact.get("uri")
    if not isinstance(raw, str):
        return None, None
    uri = urlsplit(unquote(raw))
    path = PurePosixPath(uri.path)
    if (uri.scheme or uri.netloc or uri.query or uri.fragment or path.is_absolute()
            or ".." in path.parts or "\\" in uri.path or not path.parts):
        return None, None
    line = mapping(physical.get("region", {})).get("startLine")
    relative = finding.relative_location(path.as_posix())
    if relative is None:
        return None, None
    return relative, finding.line_number(line)


def triage(raw):
    report = mapping(finding.parse(raw))
    if report.get("version") != "2.1.0" or "runs" not in report:
        raise ValueError("Expected SARIF 2.1.0 with a runs array")
    findings = []
    for run_index, run in enumerate(array(report, "runs")):
        driver = mapping(mapping(mapping(run).get("tool")).get("driver"))
        rules = array(driver, "rules")
        for result_index, result in enumerate(array(run, "results")):
            result = mapping(result)
            rule = result.get("ruleId")
            i = result.get("ruleIndex")
            if rule is None and type(i) is int and 0 <= i < len(rules):
                rule = mapping(rules[i]).get("id")
            path, line = location(result, run)
            findings.append({"at": f"/runs/{run_index}/results/{result_index}",
                             "tool": label(driver.get("name"), TOOL_NAME),
                             "rule": label(rule, finding.TOKEN), "path": path, "line": line,
                             "reported_level": label(result.get("level"), LEVEL),
                             "suppression_recorded": bool(array(result,"suppressions")),
                             "status": "needs-review"})
    return {"format":"open_security_agent.sarif-triage/1", "input_sha256":hashlib.sha256(raw).hexdigest(),
            "candidates":findings}
