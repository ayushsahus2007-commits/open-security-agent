"""Triage local SARIF 2.1.0 reports. Never follow an artifact URI."""
import hashlib
import json
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from .review import mapping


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
    return path.as_posix(), line if type(line) is int and line > 0 else None


def triage(raw):
    report = mapping(json.loads(raw))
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
                             "tool": driver.get("name"), "rule": rule, "path": path, "line": line,
                             "reported_level": result.get("level"),
                             "suppression_recorded": bool(array(result,"suppressions")),
                             "status": "needs-review"})
    return {"format":"open_security_agent.sarif-triage/1", "input_sha256":hashlib.sha256(raw).hexdigest(),
            "candidates":findings}
