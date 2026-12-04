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
    "K06": ("hostIPC", False, "Use an isolated IPC namespace."),
}
VOLUME_TYPES = frozenset(
    {"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret"}
)
PROFILES = ("legacy", "linux-policy")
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


def observation(rows, prefix, locator, settings, rule, inherited=None, default=None):
    key, desired, guidance = RULES[rule]
    source = settings
    if key not in source and inherited and key in inherited[0]:
        source, locator = inherited
    present = key in source
    value = source.get(key, default)
    if type(value) not in (bool, type(None)) or present and value is None:
        raise ValueError(f"Expected boolean at {locator}/{key}")
    state = "unresolved"
    if present or default is not None:
        state = "pass" if value == desired else "review"
    rows.append({"id": prefix + "/" + rule, "rule": rule, "state": state,
                 "at": locator + "/" + key, "observed": value, "guidance": guidance})


def policy_result(rows, prefix, rule, pointer, passed, guidance):
    rows.append({"id": prefix + "/" + rule, "rule": rule, "state": "pass" if passed else "review",
                 "at": pointer, "observed": None, "guidance": guidance})


def array(value):
    if not isinstance(value, list):
        raise ValueError("Expected a JSON array")
    return value


def additional_container_checks(rows, prefix, locator, security, pod_pointer, pod_security, container, container_path):
    def check(rule, field, predicate, guidance, inherit=False):
        value, origin = security.get(field), locator
        if inherit and field not in security and field in pod_security:
            value, origin = pod_security[field], pod_pointer
        policy_result(rows, prefix, rule, origin + "/" + field, predicate(value), guidance)

    def seccomp(value):
        return isinstance(value, dict) and value.get("type") in ("RuntimeDefault", "Localhost")

    def capability_policy(value):
        if value is None:
            return False
        capabilities = mapping(value)
        drop = array(capabilities.get("drop", []))
        add = array(capabilities.get("add", []))
        return "ALL" in drop and all(item == "NET_BIND_SERVICE" for item in add)

    check("K08", "seccompProfile", seccomp, "Declare RuntimeDefault or an approved Localhost seccomp profile.", True)
    check("K09", "runAsUser", lambda uid: uid is None or type(uid) is int and uid > 0, "Avoid UID 0.", True)
    check("K10", "capabilities", capability_policy, "Drop ALL capabilities. Add only NET_BIND_SERVICE if required.")
    check("K11", "procMount", lambda value: value in (None, "Default"), "Use the default proc filesystem masks.")
    host_ports = [mapping(port).get("hostPort", 0) for port in array(container.get("ports", []))]
    policy_result(rows, prefix, "K12", container_path + "/ports",
                  all(type(port) is int and port == 0 for port in host_ports), "Avoid binding a host port.")


def audit(raw, profile="legacy"):
    if profile not in PROFILES:
        raise ValueError("Unsupported Kubernetes review profile")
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
    for rule in (("K04", "K05", "K06") if profile == "linux-policy" else ("K04", "K05")):
        observation(rows, resource, pointer, spec, rule, default=False if profile == "linux-policy" else None)
    if profile == "linux-policy":
        volumes = array(spec.get("volumes", []))
        policy_result(rows, resource, "K07", pointer + "/volumes",
                      all(len(set(mapping(volume)) - {"name"}) == 1
                          and set(volume) - {"name"} <= VOLUME_TYPES for volume in volumes),
                      "Use a supported Restricted policy volume type.")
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
            container_path = f"{pointer}/{category}/{index}"
            locator = container_path + "/securityContext"
            security = mapping(container.get("securityContext", {}))
            for rule in ("K01", "K02", "K03"):
                inherited = (pod_security, pointer + "/securityContext") if rule == "K03" else None
                observation(rows, prefix, locator, security, rule, inherited,
                            default=False if profile == "linux-policy" and rule == "K01" else None)
                if profile == "linux-policy" and rule in ("K02", "K03") and rows[-1]["state"] == "unresolved":
                    rows[-1]["state"] = "review"
            if profile == "linux-policy":
                additional_container_checks(rows, prefix, locator, security, pointer + "/securityContext",
                                            pod_security, container, container_path)
    report = {"format": "open_security_agent.review/1", "resource": resource,
              "input_sha256": hashlib.sha256(raw).hexdigest(), "source": SOURCE, "observations": rows}
    if profile != "legacy":
        report["profile"] = profile
    return report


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
    if before.get("profile", "legacy") != after.get("profile", "legacy"):
        raise ValueError("Compare reports generated using the same review profile")
    if before.get("resource") != after.get("resource"):
        raise ValueError("Compare two revisions of the same named resource and namespace")
    return [{"id": k, "before": old.get(k), "after": new.get(k),
             "outcome": "not-comparable" if k not in old or k not in new else
             "corrected-declaration" if old[k] == "review" and new[k] == "pass" else
             "unchanged" if old[k] == new[k] else "changed"}
            for k in sorted(old.keys() | new.keys())]


def retest_manifests(before, after):
    """Evaluate both manifests with built-in policy checks and compare matching observations."""
    if max(len(before), len(after)) > 8 * 1024 * 1024:
        raise ValueError("Manifest exceeds 8 MiB")
    old, new = (audit(raw, "linux-policy") for raw in (before, after))
    return {"format": "open_security_agent.policy_retest/1", "method": "static-manifest",
            "profile": "linux-policy", "source": SOURCE, "resource": old["resource"],
            "before_sha256": old["input_sha256"], "after_sha256": new["input_sha256"],
            "checks_executed": {"before": len(old["observations"]), "after": len(new["observations"])},
            "changes": compare(old, new)}
