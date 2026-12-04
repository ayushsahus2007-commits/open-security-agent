"""Replay the bundled synthetic authorization telemetry without network access."""
import hashlib

from .catalog import ROOT
from .finding import parse


def demo():
    raw = (ROOT / "examples/incident-replay.json").read_bytes()
    events = parse(raw)["events"]
    attempts = {}
    alerts = []
    unavailable = 0
    for index, event in enumerate(events):
        kind, source = event["event"], event["source"]
        if kind == "audit.unavailable":
            unavailable += 1
        elif kind == "access.denied":
            attempts[source] = attempts.get(source, 0) + 1
            if attempts[source] == 3:
                alerts.append({"rule": "repeat-denial", "pointer": f"/events/{index}"})
    return {"schema": "open-security-agent/replay@1", "dataset": "synthetic authorization telemetry",
            "input_sha256": hashlib.sha256(raw).hexdigest(), "events": len(events),
            "alerts": alerts, "telemetry_gaps": unavailable}
