"""Print a DeepSeek Harness web profile patch, using this checkout and interpreter."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
plugins = [
    {"id":"persona","name":"@deepseek-ai/dsh-persona","config":{"prefix":"Use the Open Security Agent local evidence review. Read AGENTS.md and agents/red.md."}},
    {"id":"agent-instructions","name":"@deepseek-ai/dsh-agent-instructions","config":{"maxBytes":16384}},
    {"id":"skill-filesystem","name":"@deepseek-ai/dsh-skill-filesystem"},
    {"id":"tool-skill","name":"@deepseek-ai/dsh-tool-skill"},
]
preset = {"id":"preset-open_security_agent","name":"@deepseek-ai/dsh-agent-preset",
          "config":{"id":"open_security_agent","order":0,"plugins":plugins}}
client = {"id":"mcp-open_security_agent","name":"@deepseek-ai/dsh-mcp-client","config":{
    "serverName":"open_security_agent","transport":"stdio","command":sys.executable,
    "args":[str(root / "integrations/mcp_server.py")],"cwd":str(root),
    "toolCallTimeoutMs":15000,"startupTimeoutMs":20000}}
print(json.dumps([{"id":"agent-preset-registry","config":{"default":"open_security_agent"}}, {"insert":[preset,client]}],indent=2))
