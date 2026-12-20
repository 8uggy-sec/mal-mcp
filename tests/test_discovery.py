"""Exercise MCP discovery and benign file checks over stdio without external analyzers."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mal_mcp import __version__
from mal_mcp import server as app


class TestDiscovery(unittest.IsolatedAsyncioTestCase):
    async def test_static_only_discovery_ignores_inherited_enables(self):
        with tempfile.TemporaryDirectory() as temp:
            fixture = Path(temp) / "demo.txt"
            fixture.write_text("benign fixture", encoding="utf8")
            params = StdioServerParameters(
                command=sys.executable,
                args=["-B", str(Path(app.__file__)), "--static-only"],
                env={**dict.fromkeys(app._GATES, "1"), "MAL_MCP_SAMPLE_ROOT": temp, "MAL_MCP_OUTPUT_ROOT": temp},
            )
            async with stdio_client(params) as (reader, writer):
                async with ClientSession(reader, writer) as client:
                    info = await client.initialize()
                    self.assertIn("Static-only", info.instructions)
                    tools = {tool.name: tool.inputSchema for tool in (await client.list_tools()).tools}
                    self.assertEqual(set(tools), {
                        "get_file_hash", "die_analyze", "floss_extract_strings", "capa_analyze",
                        "strings_extract", "entropy_analysis", "pe_info", "sigcheck_analyze", "triage_full",
                        "pcap_analyze", "yara_scan", "vbs_analyze", "generate_ioc_report", "extract_stage_candidates",
                        "multistage_static_triage",
                    })
                    for name in ("yara_scan", "generate_ioc_report", "extract_stage_candidates"):
                        self.assertEqual(set(tools[name]["properties"]), {"file_path"})
                    self.assertNotIn("allow_fetch", tools["multistage_static_triage"]["properties"])
                    self.assertTrue((await client.call_tool("wireshark_capture", {"duration": "invalid"})).isError)
                    result = await client.call_tool("get_file_hash", {"file_path": str(fixture)})
                    self.assertIn("SHA256:", result.content[0].text)
                    script = fixture.with_suffix(".vbs")
                    script.write_text("' harmless script comment", encoding="utf8")
                    notice = await client.call_tool("capa_analyze", {"file_path": str(script)})
                    self.assertFalse(notice.isError)
                    self.assertIn("Not applicable", notice.content[0].text)
                    self.assertIn("generate_ioc_report", notice.content[0].text)

    def test_status_and_invalid_modes(self):
        with patch.dict(os.environ, dict.fromkeys(app._GATES, "1")), \
             patch.object(sys, "argv", ["mal-mcp", "--static-only", "--status"]), \
             patch.object(app, "_print_status") as status:
            app.main()
            self.assertEqual(status.call_args.args[1:], ("static-only", "stdio"))
            self.assertTrue(all(os.environ[key] == "0" for key in app._GATES))
        for args in (["--static-only", "--sse"], ["--stat"]):
            with patch.object(sys, "argv", ["mal-mcp", *args]), patch("sys.stderr"), self.assertRaises(SystemExit):
                app.main()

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
                self.assertEqual(len({tool.name for tool in tools}), 54)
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
