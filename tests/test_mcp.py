import importlib.util
import json
import sys
import unittest
from open_security_agent.catalog import ROOT


@unittest.skipUnless(importlib.util.find_spec("mcp"),"install requirements-mcp.txt")
class ProtocolTest(unittest.IsolatedAsyncioTestCase):
    async def test_protocol_roundtrip(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        server=StdioServerParameters(command=sys.executable,args=[str(ROOT/"integrations/mcp_server.py")])
        async with stdio_client(server) as (read,write):
            async with ClientSession(read,write) as client:
                await client.initialize()
                resources=await client.list_resources()
                self.assertGreaterEqual(len(resources.resources),69)
                oracle=next(r for r in resources.resources if str(r.uri).endswith("/redes-oracle-listener"))
                page=await client.read_resource(oracle.uri)
                self.assertIn("Oracle",page.contents[0].text)
                result=await client.call_tool("find_notes",{"query":"Oracle listener","limit":1})
                self.assertFalse(result.isError)
                self.assertIn("redes-oracle-listener",str(result.content))
                raw = (ROOT / "examples/scanner-exports/gitleaks.json").read_text()
                imported = await client.call_tool("scan", {"tool": "gitleaks", "report_json": raw})
                self.assertFalse(imported.isError)
                self.assertNotIn("fixture-value-never-export", str(imported.content))
                normalized = imported.structuredContent
                self.assertEqual(normalized["findings"][0]["state"], "unresolved")
                checked = await client.call_tool("verify", {"report_json": json.dumps(normalized),
                                                            "original_json": raw})
                self.assertTrue(checked.structuredContent["input_verified"])
                tools=await client.list_tools()
                self.assertEqual({t.name for t in tools.tools},{"find_notes","list_domains","scan","verify","compare","retest","coverage"})
