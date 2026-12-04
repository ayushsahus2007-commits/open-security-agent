"""Replay the bundled synthetic authorization and monitoring telemetry."""
import hashlib

from .catalog import ROOT
from .finding import parse


def evaluate(raw):
    events = parse(raw)["events"]
    denials = {}
    revoked = set()
    alerts = []
    unavailable = 0
    for index, event in enumerate(events):
        kind = event["event"]
        identity = event["source"], event["control"]
        rule = None
        if kind == "audit.unavailable":
            unavailable += 1
        elif kind == "policy.revoked":
            revoked.add(identity)
        elif kind == "policy.restored":
            revoked.discard(identity)
        elif kind == "access.granted":
            denials.pop(identity, None)
            if identity in revoked:
                rule = "grant-after-revocation"
        elif kind == "access.denied":
            denials[identity] = denials.get(identity, 0) + 1
            if denials[identity] == 3:
                rule = "repeat-denial"
        if rule:
            alerts.append({"rule": rule, "pointer": f"/events/{index}"})
    return {"schema": "open-security-agent/replay@1", "dataset": "synthetic authorization telemetry",
            "input_sha256": hashlib.sha256(raw).hexdigest(), "events": len(events),
            "alerts": alerts, "telemetry_gaps": unavailable}


def demo():
    return evaluate((ROOT / "examples/incident-replay.json").read_bytes())
