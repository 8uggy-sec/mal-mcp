"""Network evidence regression tests. No interfaces, live packets or network requests."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import psutil

from mal_mcp.reporting import result_status
from mal_mcp.tools import dynamic, network


class NetworkEvidenceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "fixture.pcap"
        env = patch.dict(os.environ, {"MAL_MCP_OUTPUT_ROOT": tmp.name, "MAL_MCP_ENABLE_DYNAMIC": "0"})
        env.start()
        self.addCleanup(env.stop)
        fake = patch.object(network, "resolve_tool", return_value="fake-tshark")
        fake.start()
        self.addCleanup(fake.stop)
        runner = patch.object(network, "run_command_async", new_callable=AsyncMock)
        self.run_cmd = runner.start()
        self.addCleanup(runner.stop)

    async def test_offline_pcap_one_pass_with_frame_references(self):
        self.path.write_bytes(b"fixture")
        rows = [
            ["1", "False", "Lab.Example", "", "", "", "", "", "192.0.2.1", "", "", "53"],
            ["2", "True", "response.example", "", "", "", "", "", "192.0.2.2", "", "", "5000"],
            ["3", "", "", "GET", "web.example", "/path?debug=private", "Browser", "", "8.8.8.8", "", "80", ""],
            ["4", "", "", "", "", "", "", "TLS.example", "", "2606:4700:4700::1111", "443", ""],
            ["5", "0", "lab.example", "", "", "", "", "", "192.0.2.1", "", "", "53"],
        ]
        output = "\r\n".join("\t".join(row) for row in rows)
        self.run_cmd.return_value = (output, "", 0)
        report = await network.pcap_analyze(str(self.path))
        self.assertEqual(result_status(report), "ok")
        self.run_cmd.assert_awaited_once()
        cmd = self.run_cmd.await_args.args[0]
        self.assertIn("-n", cmd)
        self.assertTrue(Path(cmd[cmd.index("-r") + 1]).samefile(self.path))
        self.assertNotIn("-i", cmd)
        self.assertNotIn("http.request.uri", cmd)
        self.assertNotIn("response", report)
        self.assertNotIn("private", report)
        self.assertEqual(report.count("lab[.]example"), 1)
        self.assertIn("first frame 3] GET web[.]example /path", report)
        self.assertIn("first frame 4] tls[.]example", report)
        self.assertIn("TCP [2606:4700:4700::1111]:443", report)
        self.assertIn("UDP 192[.]0[.]2[.]1:53", report)
        self.assertIn("Public destinations (2 unique)", report)
        self.assertIn("BEGIN UNTRUSTED DATA", report)

    async def test_invalid_input_is_not_a_negative_finding(self):
        for size in (None, 0):
            if size == 0:
                self.path.touch()
            self.assertEqual(result_status(await network.pcap_analyze(str(self.path))), "failed")
        self.run_cmd.assert_not_awaited()
        self.path.write_bytes(b"fixture")
        for code, output, status in ((1, "", "failed"), (-1, "", "timeout"), (0, "", "partial"),
                                     (0, "bad fields", "failed")):
            with self.subTest(code=code, status=status):
                self.run_cmd.return_value = (output, "no raw stderr", code)
                report = await network.pcap_analyze(str(self.path))
                self.assertEqual(result_status(report), status)
                self.assertNotIn("no raw stderr", report)
                self.assertNotIn("No external IP", report)

    def test_packet_limit_and_malformed_records_are_explicit(self):
        row = "1\t0\tlab.example" + "\t" * 9
        with patch.object(network, "_MAX_FRAMES", 2):
            self.assertEqual(result_status(network._packet_report(self.path, row + "\n" + row)), "ok")
            report = network._packet_report(self.path, row + "\ninvalid\n" + row)
        self.assertEqual(result_status(report), "partial")
        self.assertIn("stopped after 2", report)
        self.assertIn("Unreadable field rows: 1", report)
        self.assertIn("lab[.]example", report)

    async def test_capture_gate_and_existing_file_protection(self):
        existing = b"previous evidence"
        self.path.write_bytes(existing)
        self.assertEqual(result_status(await network.wireshark_capture(1, str(self.path))), "skipped")
        os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
        self.assertEqual(result_status(await network.wireshark_capture(1, str(self.path))), "failed")
        self.assertEqual(self.path.read_bytes(), existing)
        self.run_cmd.assert_not_awaited()

    async def test_capture_verifies_a_frame_and_preserves_partial_evidence(self):
        os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
        for i, (exit_code, first_frame, expected) in enumerate([
            (1, "1", "failed"), (-1, "1", "timeout"), (0, "", "partial"), (0, "1", "ok"),
        ]):
            target = self.root / f"recording-{i}.pcap"

            async def simulated(cmd, timeout):
                if "-w" in cmd:
                    self.assertIn("-n", cmd)
                    target.write_bytes(b"mock recording")
                    return "", "", exit_code
                self.assertIn("-r", cmd)
                return first_frame, "", 0

            self.run_cmd.side_effect = simulated
            report = await network.wireshark_capture(1, str(target))
            self.assertEqual(result_status(report), expected)
            self.assertEqual(target.read_bytes(), b"mock recording")
            self.assertEqual("Capture Complete" in report, expected == "ok")

    async def test_empty_capture_does_not_leave_a_stale_destination(self):
        os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
        self.run_cmd.return_value = ("", "", 0)
        result = await network.wireshark_capture(1, str(self.path))
        self.assertEqual(result_status(result), "failed")
        self.assertFalse(self.path.exists())

    async def test_filtered_socket_counts_and_wrapping(self):
        sockets = {
            (3, "TCP", "127.0.0.1:5001", "*:*", "LISTEN"): "other",
            (4, "TCP", "127.0.0.1:5002", "*:*", "LISTEN"): "demo",
            (4, "UDP", "127.0.0.1:5002", "*:*", "NONE"): "demo",
        }
        with patch.object(network, "_socket_snapshot", return_value=sockets):
            result = await network.network_connections_list(filter_pid=4, state="listen")
        self.assertIn("Matching socket states: 1 of 3", result)
        self.assertIn("BEGIN UNTRUSTED DATA", result)
        self.assertNotIn("other", result)
        self.assertNotIn("UDP", result)

    async def test_monitor_compares_cache_to_baseline_and_flags_missed_poll(self):
        socket = (52, "TCP", "127.0.0.1:3456", "127.0.0.1:80", "ESTABLISHED")
        with patch.object(network, "_socket_snapshot", side_effect=[{}, psutil.AccessDenied(), {socket: "demo"}]), \
             patch.object(network, "_dns_snapshot", AsyncMock(side_effect=[{"old.example"}, {"old.example", "new.example"}])), \
             patch.object(network.asyncio, "sleep", AsyncMock()):
            result = await network.monitor_network(2)
        self.assertEqual(result_status(result), "partial")
        self.assertIn("missed: 1/2", result)
        self.assertIn("new[.]example", result)
        self.assertNotIn("old", result)
        self.assertIn("PID: 52 demo", result)
        self.assertIn("no PID attribution", result)

    async def test_monitor_does_not_claim_an_empty_snapshot_on_error(self):
        with patch.object(network, "_socket_snapshot", side_effect=psutil.AccessDenied()):
            self.assertEqual(result_status(await network.monitor_network(1)), "failed")
        with patch.object(network, "_socket_snapshot", return_value={}), \
             patch.object(network, "run_powershell_async", AsyncMock(return_value=("", "", 1))), \
             patch.object(network.asyncio, "sleep", AsyncMock()):
            result = await network.monitor_network(1)
        self.assertEqual(result_status(result), "partial")
        self.assertIn("DNS cache baseline unavailable", result)
        self.assertNotIn("New DNS cache entries: 0", result)

    def test_procmon_examples_stay_with_observed_pids(self):
        path = self.root / "procmon.csv"
        path.write_text(
            "Process Name,PID,Operation,Path,Result\n"
            "other.exe,17,TCP Send,unrelated.example:80,SUCCESS\n"
            "demo.exe,23,UDP Send,dns.example:53,SUCCESS\n"
            "demo.exe,23,TCP Connect,lab.example:443,FAILED\n", encoding="utf-8",
        )
        report = dynamic._analyze_procmon_csv(str(path), "test.pml", tracked_pids={23})
        self.assertIn("TCP 1, UDP 1", report)
        self.assertIn("CSV line 3, PID 23: UDP Send | dns[.]example:53", report)
        self.assertIn("lab[.]example:443 | FAILED", report)
        self.assertNotIn("unrelated", report)
        self.assertIn("BEGIN UNTRUSTED DATA", report)
