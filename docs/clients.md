# Use your coding agent

Open the Open Security Agent checkout as a workspace. Give the client access to a second local source folder only when that folder is part of your review. Use this prompt on any client:

> Read AGENTS.md and agents/red.md from the Open Security Agent checkout. Review the scoped local change with the most relevant skill in skills/. Keep verified facts, assumptions and unreviewed surfaces visible. Run python -m open_security_agent from the Open Security Agent directory. Use the builder role only for a requested change.

| Client | Project entry in this release | How to start |
| --- | --- | --- |
| Codex | AGENTS.md, .agents/skills/open-security-agent-review and .codex/agents/*.toml | Open this checkout and request the open-security-agent-review skill. The eight custom roles are available to clients supporting project agents. |
| Claude Code | CLAUDE.md, .claude/skills/open-security-agent-review and .claude/agents/*.md | Open this checkout, enter `/open-security-agent-review` and name a file. The leader can delegate to `open-security-agent-security-review`. |
| Cursor | .cursor/rules/open_security_agent.mdc and AGENTS.md | Open the folder and mention `@open-security-agent` or explicitly ask the agent to read AGENTS.md. |
| Grok Build | AGENTS.md | Open the checkout in a trusted session and paste the shared prompt. |
| Antigravity | GEMINI.md, AGENTS.md and .agents/skills/open-security-agent-review | Open the workspace and ask to use open-security-agent-review on the sample manifest. |
| DeepSeek Harness | AGENTS.md, .dsh/skills/open-security-agent-review and an optional Cordis profile | Open this checkout as the session workspace. For searchable MCP resources use the profile below. |

The project includes eight native role declarations for each of Codex and Claude. The other entries use role briefs on demand. Host versions and permissions determine tool and model access. The profile for Harness emphasizes skills and the catalog. The terminal CLI can perform the manifest or browser check separately. [Validation by client](validation.md)

## MCP for the local catalog and evidence tools

The stdio server supports SDK 1.29 and 2.3. The installation extra permits both major versions. The protocol checks exercise resource listing, resource reads, and tool calls on both.

From the checkout, create a virtual environment using Python 3.11 or later:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-mcp.txt
```

In a client's MCP settings, add a **stdio** server named `open_security_agent`. Choose the absolute path to `.venv/bin/python` for the executable and the absolute path to `integrations/mcp_server.py` as its single argument. On Windows use `.venv\Scripts\python.exe`. The server locates the index relative to its own file. It publishes `open-security-agent://notes/<id>` resources, `find_notes` and `list_domains`. Some clients show tools but omit resource browsing in the UI. The same list is available through the CLI. The server also supports `retest_manifests` for built-in static policy checks over two supplied JSON manifests.

## Harness web profile on Kali

With the venv prepared, run these commands from the checkout. The patch contains absolute paths. Regenerate it if you move the checkout. Use a compatible Node version (24.9+ for the tested release).

```bash
mkdir -p .open-security-agent-runs
.venv/bin/python integrations/deepseek_patch.py > .open-security-agent-runs/open_security_agent.cordis.yml
npx --yes --package @deepseek-ai/dsh@0.2.2-rc.5 -- dsh web --patch "$PWD/.open-security-agent-runs/open_security_agent.cordis.yml" --host 127.0.0.1
```

Open the local URL printed by Harness, select this checkout as the workspace, select the **open_security_agent** preset and configure your model in Harness. To check configuration without starting a model session, replace the profile-specific `--host 127.0.0.1` arguments with `--dump-config`. [Official Harness](https://github.com/deepseek-ai/deepseek-harness)

## Portable specialty installation

Run `python3 integrations/install_skills.py --help`. The modes are `codex`, `claude`, `both` (Codex and Claude), `antigravity` and `deepseek`. They copy the seven self-contained specialty folders. The complete kit runs from its checkout. For Cursor or Grok Build, point the agent at the checkout README and role briefs.

[Codex skills](https://developers.openai.com/codex/skills/) · [Codex agents](https://developers.openai.com/codex/subagents/) · [Claude Code skills](https://code.claude.com/docs/en/skills) · [Claude subagents](https://code.claude.com/docs/en/sub-agents) · [Cursor rules](https://cursor.com/docs/context/rules) · [Grok Build](https://x.ai/news/grok-build-cli) · [Antigravity workspace rules](https://antigravity.google/docs/commands/learn/)
