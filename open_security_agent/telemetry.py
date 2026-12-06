"""Project local SOC alert exports to a minimal, traceable record."""
import hashlib
import json
import re
from datetime import UTC, datetime

from .assessment import invalid_constant, unique_fields

SOURCES = ("wazuh", "suricata")
MAX_BYTES = 2 * 1024 * 1024
MAX_LINES = 5000
RULE_ID = re.compile(r"[0-9]{1,12}\Z")


def timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("Expected a timestamp with a UTC offset")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Expected a timestamp with a UTC offset")
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def project(source, event):
    if not isinstance(event, dict):
        raise ValueError("Expected a JSON object")
    if source == "wazuh":
        rule = event.get("rule")
        rule_field, level_field, maximum = "id", "level", 16
    else:
        if not isinstance(event.get("event_type"), str):
            raise ValueError("Expected an EVE event type")
        if event["event_type"] != "alert":
            return None
        rule = event.get("alert")
        rule_field, level_field, maximum = "signature_id", "severity", 255
    if not isinstance(rule, dict):
        raise ValueError("Missing alert metadata")
    rule_id = rule.get(rule_field)
    if type(rule_id) is int:
        if not 0 <= rule_id <= 999_999_999_999:
            raise ValueError("Invalid alert rule identifier")
        rule_id = str(rule_id)
    if not isinstance(rule_id, str) or not RULE_ID.fullmatch(rule_id):
        raise ValueError("Invalid alert rule identifier")
    level = rule.get(level_field)
    if type(level) is not int or not (
        (0 if source == "wazuh" else 1) <= level <= maximum
    ):
        raise ValueError("Invalid native severity")
    return {"rule_id": rule_id, "native_severity": level, "timestamp_utc": timestamp(event.get("timestamp"))}


def summarize(source, raw):
    if source not in SOURCES:
        raise ValueError("Unknown telemetry source")
    if len(raw) > MAX_BYTES:
        raise ValueError("Telemetry input exceeds 2 MiB")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise ValueError("Telemetry input must be UTF-8; re-export it without UTF-16 encoding")
    alerts = []
    skipped = 0
    # The digest covers the bytes as supplied; a UTF-8 byte-order mark is ignored when parsing.
    lines = raw.removeprefix(b"\xef\xbb\xbf").split(b"\n")
    if len(lines) - int(lines[-1] == b"") > MAX_LINES:
        raise ValueError("Telemetry input exceeds 5000 lines")
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields,
                               parse_constant=invalid_constant)
            alert = project(source, event)
        except (ValueError, OverflowError, RecursionError):
            raise ValueError(f"Invalid {source} input at line {number}") from None
        if alert is None:
            skipped += 1
        else:
            alerts.append({**alert, "line": number})
    return {"schema": "open-security-agent/telemetry-summary@1",
            "source": source, "input_sha256": hashlib.sha256(raw).hexdigest(),
            "alerts": alerts, "alert_count": len(alerts), "non_alert_count": skipped,
            "basis": "Source alerts only. Native severity is source-specific. Incident status and sensor coverage require separate evidence."}
