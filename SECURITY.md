# Reporting a security issue

Report privately through **Security → Report a vulnerability** on this repository. Private vulnerability reporting is enabled, so the report is visible only to you and the maintainer. Do not open a public issue for a suspected vulnerability.

Include the affected Open Security Agent version or commit, the component, the expected behavior and the observed impact, with minimal synthetic evidence. Remove private system names, user data and credentials. The maintainer coordinates triage and any fix in the private advisory and credits the reporter when the fix is published, unless you ask otherwise.

## Supported versions

Fixes are made on `main` and released as the next version. Only the latest release is supported.

## What counts as a vulnerability here

This toolkit reads scanner exports, manifests and telemetry that may be attacker-controlled, and a coding agent drives it. These are in scope:

- reading or writing a file outside the declared `--scope` or outside the target project of `install`;
- text from an input file reaching the agent as an instruction through a report field;
- a `retest` or `verify` result that reports a finding as resolved when the evidence does not support it;
- code execution, hangs or unbounded memory use from a crafted input;
- anything that lets a change to this repository alter the published catalog, package or site without review.

A wrong or outdated statement in a knowledge note is a normal bug. Open an issue or a pull request for it.

## Integrity of what you install

Evidence digests in reports are SHA-256 over the supplied bytes. They show that a report matches its input. They do not show who produced the input, because nothing is signed. Over MCP the digest covers the text the agent supplied, not a file on disk.
