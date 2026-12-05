# Review local SOC telemetry

The CLI accepts Wazuh `alerts.json` exports and Suricata EVE alert exports as UTF-8 JSON Lines. The included files use synthetic records. On a source checkout:

```bash
python -m open_security_agent telemetry-summary wazuh wazuh.jsonl --scope examples/telemetry
python -m open_security_agent telemetry-summary suricata suricata.jsonl --scope examples/telemetry
```

MCP clients can pass the same text to `telemetry_summary` as `export_jsonl` and specify the sensor in `source`. Use a bounded export of up to 2 MiB or 5,000 physical lines. Blank lines are ignored and valid Suricata non-alert events are counted separately.

The result contains the original byte digest, one-based line, rule ID, native severity, and UTC timestamp. IPs, hostnames, raw messages, payloads and field values outside that projection are omitted. Invalid lines return an error with the source and line number. A Windows or remote host can supply already scoped data through MCP.

Treat each row as a source alert. Severity scales are specific to the source, and incident status remains an analyst determination. Record sensor reach, source filters, the observation interval, and configuration before interpreting a quiet export. Use the [Sigma validation note](../knowledge/detection/sigma-logsource-validation.md) when verifying rule mappings.

[Wazuh alert management](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) · [Suricata EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html)
