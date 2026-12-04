"""Review explicit declarations in Kubernetes JSON without cluster access."""
import hashlib
import json
import re

SOURCE = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
RULES = {
    "K01": ("privileged", False, "Disable privileged mode for this container."),
    "K02": ("allowPrivilegeEscalation", False, "Set allowPrivilegeEscalation to false."),
    "K03": ("runAsNonRoot", True, "Require a non-root user at container or pod level."),
    "K04": ("hostNetwork", False, "Use an isolated pod network unless an exception is documented."),
    "K05": ("hostPID", False, "Use an isolated process namespace."),
}
TEMPLATES = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}
META_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}\Z")


def name(value):
    if not isinstance(value, str) or not META_NAME.fullmatch(value):
        raise ValueError("Expected a Kubernetes resource name")
    return value


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def observation(rows, prefix, locator, settings, rule, inherited=None):
    key, desired, guidance = RULES[rule]
    source = settings
    if key not in source and inherited and key in inherited[0]:
        source, locator = inherited
    present = key in source
    value = source.get(key)
    if present and type(value) is not bool:
        raise ValueError(f"Expected boolean at {locator}/{key}")
    state = "unresolved"
    if present:
        state = "pass" if value == desired else "review"
    rows.append({"id": prefix + "/" + rule, "rule": rule, "state": state,
                 "at": locator + "/" + key, "observed": value, "guidance": guidance})


def audit(raw):
    obj = mapping(json.loads(raw))
    kind = obj.get("kind")
    if not isinstance(kind, str):
        raise ValueError("Expected a Kubernetes kind")
    versions = {"Pod": "v1", "Job": "batch/v1", "CronJob": "batch/v1",
                **dict.fromkeys(TEMPLATES - {"Job"}, "apps/v1")}
    if kind not in versions or obj.get("apiVersion") != versions[kind]:
        raise ValueError("Unsupported Kubernetes kind or apiVersion")
    meta = mapping(obj.get("metadata"))
    resource = "/".join([name(meta.get("namespace", "default")), str(kind), name(meta.get("name"))])
    pointer = "/spec"
    if kind in TEMPLATES:
        pointer += "/template/spec"
    elif kind == "CronJob":
        pointer += "/jobTemplate/spec/template/spec"
    elif kind != "Pod":
        raise ValueError("Supported inputs: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob")
    spec = obj
    for part in pointer[1:].split("/"):
        spec = mapping(spec.get(part))
    os_name = mapping(spec.get("os", {})).get("name", "linux")
    if os_name != "linux":
        raise ValueError("These checks require a Linux pod spec")
    rows = []
    for rule in ("K04", "K05"):
        observation(rows, resource, pointer, spec, rule)
    pod_security = mapping(spec.get("securityContext", {}))
    if not isinstance(spec.get("containers"), list) or not spec["containers"]:
        raise ValueError("At least one container required")
    names = set()
    for category in ("containers", "initContainers", "ephemeralContainers"):
        containers = spec.get(category, [])
        if not isinstance(containers, list):
            raise ValueError(f"Expected array at {pointer}/{category}")
        for index, item in enumerate(containers):
            container = mapping(item)
            identity = name(container.get("name"))
            if identity in names:
                raise ValueError("Duplicate container name")
            names.add(identity)
            prefix = f"{resource}/{category}/{identity}"
            locator = f"{pointer}/{category}/{index}/securityContext"
            security = mapping(container.get("securityContext", {}))
            for rule in ("K01", "K02", "K03"):
                inherited = (pod_security, pointer + "/securityContext") if rule == "K03" else None
                observation(rows, prefix, locator, security, rule, inherited)
    return {"format": "open_security_agent.review/1", "resource": resource, "input_sha256": hashlib.sha256(raw).hexdigest(),
            "source": SOURCE, "observations": rows}


def compare(before, after):
    def states(report):
        if mapping(report).get("format") != "open_security_agent.review/1" or not isinstance(report.get("observations"), list):
            raise ValueError("Expected open_security_agent.review/1")
        result = {}
        for row in report["observations"]:
            key = mapping(row).get("id")
            state = row.get("state")
            if not isinstance(key, str) or key in result or state not in ("pass", "review", "unresolved"):
                raise ValueError("Invalid or duplicate observation")
            result[key] = state
        return result

    old, new = states(before), states(after)
    if before.get("resource") != after.get("resource"):
        raise ValueError("Compare two revisions of the same named resource and namespace")
    return [{"id": k, "before": old.get(k), "after": new.get(k),
             "outcome": "not-comparable" if k not in old or k not in new else
             "corrected-declaration" if old[k] == "review" and new[k] == "pass" else
             "unchanged" if old[k] == new[k] else "changed"}
            for k in sorted(old.keys() | new.keys())]
