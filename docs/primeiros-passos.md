# Start with the examples

Open this checkout in Codex, Claude Code, Cursor, Grok Build, Antigravity, or DeepSeek Harness. Give it this prompt:

> Read AGENTS.md and agents/red.md. Review examples/before/pod.json. Explain the declaration that needs review and identify its evidence. Compare it with examples/after/pod.json and state which questions would still require runtime evidence.

Try the examples from the repository root:

```sh
python3 -m open_security_agent demo
python3 -m open_security_agent replay-demo
python3 -m open_security_agent scan checkov checkov.json --scope examples/scanner-exports
```

The demo uses synthetic data. For your own authorized work, share the project and revision or reviewed artifact with the client and specify the scope. To install specialty skills from this checkout:

```sh
python3 integrations/install_skills.py both --project "/path/to/your/project"
```

The installer preserves identical copies and reports naming conflicts. See the [agent setup guide](clients.md), [local browser tool](browser.md), and [finding evidence contract](finding-schema.md).
