"""Exercise MCP discovery over stdio without invoking analysis tools."""

import json
import sys
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mal_mcp import __version__


class TestDiscovery(unittest.IsolatedAsyncioTestCase):
    async def test_server_metadata_and_read_only_content(self):
        server = StdioServerParameters(
            command=sys.executable,
            args=["-B", str(Path(__file__).resolve().parents[1] / "server.py")],
        )
        async with stdio_client(server) as (reader, writer):
            async with ClientSession(reader, writer) as client:
                info = (await client.initialize()).serverInfo
                self.assertEqual(info.name, "mal-mcp")
                self.assertEqual(info.version, __version__)

                tools = (await client.list_tools()).tools
                self.assertEqual(len({tool.name for tool in tools}), 53)
                manifest_path = Path(__file__).resolve().parents[1] / "lhm.plugin.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(manifest["version"], info.version)
                self.assertCountEqual(
                    [tool.name for tool in tools], [entry["name"] for entry in manifest["tools"]]
                )

                prompts = (await client.list_prompts()).prompts
                self.assertIn("review_evidence", {p.name for p in prompts})
                prompt = await client.get_prompt("review_evidence")
                self.assertIn("Do not run tools", prompt.messages[0].content.text)

                resources = (await client.list_resources()).resources
                by_uri = {str(r.uri): r for r in resources}
                guide = by_uri["mal-mcp://docs/safety"]
                self.assertEqual(guide.mimeType, "text/markdown")
                result = await client.read_resource(guide.uri)
                self.assertIn("disabled by default", result.contents[0].text)
