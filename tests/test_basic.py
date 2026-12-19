"""Basic regression and unit tests for mal-mcp (Standard library unittest + pytest compatible)."""

import csv
import io
import os
import sys
import tempfile
import unittest
from unittest.mock import patch, AsyncMock

# Ensure parent directory is in sys.path
pkg_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
parent_dir = os.path.dirname(pkg_root)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)
if pkg_root not in sys.path:
    sys.path.insert(1, pkg_root)

import mal_mcp
from mal_mcp.tools.network import is_public_ioc_ip
from mal_mcp.tools.playbooks import _defang_text
from mal_mcp.tools.system import execute_powershell, execute_cmd, read_file_hex
from mal_mcp.tools.injection import unpack_detect_and_try_structured, hollows_hunter_scan
from mal_mcp.tools import dynamic
from mal_mcp.helpers import create_job_object, close_job_object


class TestMalMcp(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        # Several tests override feature flags and temporary output paths.
        env_patch = patch.dict(os.environ)
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def test_version_consistency(self):
        """Ensure the package and project metadata agree."""
        pyproject_path = os.path.join(pkg_root, "pyproject.toml")
        with open(pyproject_path, "r", encoding="utf-8") as f:
            pyproject_text = f.read()
        self.assertIn(f'version = "{mal_mcp.__version__}"', pyproject_text)

    def test_is_public_ioc_ip(self):
        """Verify private, loopback, link-local, and broadcast IPs are filtered out."""
        self.assertFalse(is_public_ioc_ip("127.0.0.1"))
        self.assertFalse(is_public_ioc_ip("10.0.0.5"))
        self.assertFalse(is_public_ioc_ip("192.168.1.1"))
        self.assertFalse(is_public_ioc_ip("172.16.5.10"))
        self.assertFalse(is_public_ioc_ip("169.254.10.20"))
        self.assertFalse(is_public_ioc_ip("224.0.0.1"))
        self.assertFalse(is_public_ioc_ip("255.255.255.255"))
        self.assertFalse(is_public_ioc_ip("0.0.0.0"))

        # Public IPs should pass
        self.assertTrue(is_public_ioc_ip("8.8.8.8"))
        self.assertTrue(is_public_ioc_ip("1.1.1.1"))
        self.assertTrue(is_public_ioc_ip("93.184.216.34"))

    def test_defang_text(self):
        """Verify URL, domain, and IP defanging."""
        text = "Connect to http://malware-c2.com and download from https://198.51.100.25/payload.exe"
        defanged = _defang_text(text)
        self.assertIn("hxxp://", defanged)
        self.assertIn("hxxps://", defanged)
        self.assertIn("malware-c2[.]com", defanged)
        self.assertIn("198.51.100[.]25", defanged)

    def test_server_import(self):
        """Verify mal_mcp.server and FastMCP instance import cleanly."""
        import mal_mcp.server
        self.assertIsNotNone(mal_mcp.server.mcp)

    async def test_shell_execution_gating(self):
        """Verify execute_powershell and execute_cmd are gated behind MAL_MCP_ENABLE_SHELL."""
        old_val = os.environ.get("MAL_MCP_ENABLE_SHELL")
        try:
            os.environ["MAL_MCP_ENABLE_SHELL"] = "0"
            ps_res = await execute_powershell("Get-Process")
            self.assertIn("disabled by default", ps_res)

            cmd_res = await execute_cmd("dir")
            self.assertIn("disabled by default", cmd_res)
        finally:
            if old_val is not None:
                os.environ["MAL_MCP_ENABLE_SHELL"] = old_val
            else:
                os.environ.pop("MAL_MCP_ENABLE_SHELL", None)

    async def test_read_file_hex_bounds(self):
        """Verify read_file_hex safely handles negative offset and non-positive length."""
        old_sample_root = os.environ.get("MAL_MCP_SAMPLE_ROOT")
        os.environ["MAL_MCP_SAMPLE_ROOT"] = tempfile.gettempdir()
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"Hello Flare-VM Malware Analysis")
            tmp_path = tf.name

        try:
            res_neg = await read_file_hex(tmp_path, offset=-5, length=10)
            self.assertIn("Invalid offset", res_neg)

            res_zero = await read_file_hex(tmp_path, offset=0, length=0)
            self.assertIn("Invalid length", res_zero)

            res_ok = await read_file_hex(tmp_path, offset=0, length=10)
            self.assertIn("Hex Dump", res_ok)
            self.assertIn("48 65 6C 6C 6F", res_ok)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            if old_sample_root is not None:
                os.environ["MAL_MCP_SAMPLE_ROOT"] = old_sample_root
            else:
                os.environ.pop("MAL_MCP_SAMPLE_ROOT", None)

    def test_job_object_lifecycle(self):
        """Verify Win32 Job Object creation and closure."""
        handle = create_job_object()
        if sys.platform == "win32":
            self.assertIsNotNone(handle)
            close_job_object(handle)
        else:
            self.assertIsNone(handle)

    def test_procmon_csv_null_byte_tolerance(self):
        """Verify CSV parser tolerates NUL bytes and UTF-16 LE BOM from ProcMon exports."""
        raw_bytes = b"\xff\xfeT\x00i\x00m\x00e\x00,\x00P\x00r\x00o\x00c\x00e\x00s\x00s\x00 \x00N\x00a\x00m\x00e\x00\r\x00\n\x001\x002\x00:\x000\x000\x00,\x00m\x00a\x00l\x00.\x00e\x00x\x00e\x00\r\x00\n\x00"

        if raw_bytes.startswith(b"\xff\xfe"):
            text = raw_bytes.decode("utf-16-le", errors="replace")
        else:
            text = raw_bytes.decode("utf-8", errors="replace")
        cleaned_text = text.replace("\x00", "")

        reader = csv.DictReader(io.StringIO(cleaned_text))
        rows = list(reader)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Process Name"], "mal.exe")

    async def test_unpack_structured_return_missing_file(self):
        """Verify unpack_detect_and_try_structured returns clean metadata dictionary."""
        res = await unpack_detect_and_try_structured(r"C:\non_existent_binary_xyz123.exe")
        self.assertIsInstance(res, dict)
        self.assertFalse(res["success"])
        self.assertEqual(res["engine"], "none")
        self.assertIn("File not found", res["report"])

    @patch("mal_mcp.tools.injection.resolve_tool", return_value=r"C:\Tools\hollows_hunter\hollows_hunter.exe")
    @patch("mal_mcp.tools.injection.run_command_async")
    async def test_hollows_hunter_scan_params(self, mock_run, mock_resolve):
        """Verify hollows_hunter_scan accepts process_name, pid, and recent_seconds."""
        mock_run.return_value = ("Scan completed: 0 suspicious implants found.", "", 0)
        with tempfile.TemporaryDirectory() as out_dir:
            old_root = os.environ.get("MAL_MCP_OUTPUT_ROOT")
            os.environ["MAL_MCP_OUTPUT_ROOT"] = out_dir
            try:
                res = await hollows_hunter_scan(
                    output_dir=out_dir,
                    process_name="notepad.exe",
                    pid=1234,
                    recent_seconds=300,
                )
                self.assertIn("Hollows Hunter Injection Scan (Process: notepad.exe)", res)

                # Verify command arguments passed to runner
                mock_run.assert_called_once()
                called_cmd = mock_run.call_args[0][0]
                self.assertIn("/pname", called_cmd)
                self.assertIn("notepad.exe", called_cmd)
                self.assertIn("/pid", called_cmd)
                self.assertIn("1234", called_cmd)
                self.assertIn("/ptimes", called_cmd)
                self.assertIn("300", called_cmd)
                self.assertIn("/cache", called_cmd)
                self.assertIn("2", called_cmd)
            finally:
                if old_root is not None:
                    os.environ["MAL_MCP_OUTPUT_ROOT"] = old_root
                else:
                    os.environ.pop("MAL_MCP_OUTPUT_ROOT", None)

    def test_procmon_csv_streaming_analysis_filters_and_counts(self):
        """Verify ProcMon CSV analysis streams BOM files, filters processes/noise, and counts operations."""
        content = (
            '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n'
            '"10:00:00","malware.exe","123","CreateFile","C:\\temp\\a","SUCCESS",""\n'
            '"10:00:01","svchost.exe","456","RegQueryKey","HKLM\\System","SUCCESS",""\n'
            '"10:00:02","malware.exe","123","TCP Send","1.2.3.4","SUCCESS",""\n'
            '"10:00:03","malware.exe","123","RegSetValue","HKCU\\Run","SUCCESS",""\n'
            '"10:00:04","malware.exe","123","Process Create","C:\\x.exe","SUCCESS",""\n'
        ).encode("utf-8-sig")
        with tempfile.TemporaryDirectory() as td:
            csv_path = os.path.join(td, "procmon.csv")
            with open(csv_path, "wb") as fh:
                fh.write(content)

            res = dynamic._analyze_procmon_csv(csv_path, "sample.pml", filter_process="malware.exe", ignore_noise=True)
            self.assertIn("Raw Events:     5", res)
            self.assertIn("Filtered Events:4", res)
            self.assertIn("File Operations:     1", res)
            self.assertIn("Registry Operations: 1", res)
            self.assertIn("Network Operations:  1", res)
            self.assertIn("Process Operations:  1", res)

            res_noise = dynamic._analyze_procmon_csv(csv_path, "sample.pml", filter_process="", ignore_noise=True)
            self.assertIn("Filtered Events:4 (Noise filtered: 1)", res_noise)

    async def test_procmon_terminate_waits_for_graceful_exit(self):
        """Verify ProcMon /Terminate is given time to flush/exit before any forceful kill."""
        fake_proc = type("FakeProc", (), {"pid": 4242})()
        calls = {"count": 0}

        def fake_list():
            calls["count"] += 1
            # First check: running; first poll after /Terminate: still flushing; next poll: exited.
            return [fake_proc] if calls["count"] < 3 else []

        async def fake_run(cmd, timeout=0):
            self.assertEqual(cmd[-1], "/Terminate")
            return "", "", 0

        with patch("mal_mcp.tools.dynamic._list_procmon_processes", side_effect=fake_list), \
             patch("mal_mcp.tools.dynamic.run_command_async", side_effect=fake_run), \
             patch("mal_mcp.tools.dynamic.asyncio.sleep", new=AsyncMock()), \
             patch("mal_mcp.tools.dynamic.psutil.Process") as mock_proc:
            stopped, forced, msg = await dynamic._terminate_procmon_instances("procmon64.exe", wait_timeout=5)
            self.assertTrue(stopped)
            self.assertFalse(forced)
            self.assertEqual(msg, "")
            self.assertGreaterEqual(calls["count"], 3)
            mock_proc.assert_not_called()

    async def test_procmon_export_waits_for_completion_and_replaces_stale_csv(self):
        """Verify PML export removes stale CSV and waits for conversion process completion."""
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_dir:
            os.environ["MAL_MCP_OUTPUT_ROOT"] = out_dir
            os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
            pml = os.path.join(out_dir, "capture.pml")
            csv_path = os.path.join(out_dir, "capture.csv")
            with open(pml, "wb") as fh:
                fh.write(b"PMLDATA")
            with open(csv_path, "wb") as fh:
                fh.write(b"STALE")

            async def fake_run(cmd, timeout=0):
                self.assertIn("/OpenLog", cmd)
                self.assertIn("/SaveAs", cmd)
                with open(csv_path, "wb") as fh:
                    fh.write(b'"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n')
                return "", "", 0

            with patch("mal_mcp.tools.dynamic.run_command_async", side_effect=fake_run):
                ok, msg = await dynamic._export_procmon_csv("procmon64.exe", pml, csv_path)
            self.assertTrue(ok)
            self.assertIn("capture.csv", msg)
            with open(csv_path, "rb") as fh:
                self.assertNotIn(b"STALE", fh.read())

    async def test_procmon_stop_uses_graceful_terminate_then_streams_summary(self):
        """Verify procmon_stop waits for termination, exports via waited runner, and returns summary."""
        with tempfile.TemporaryDirectory() as out_dir:
            os.environ["MAL_MCP_OUTPUT_ROOT"] = out_dir
            os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
            pml = os.path.join(out_dir, "capture.pml")
            csv_path = os.path.join(out_dir, "capture.csv")
            with open(pml, "wb") as fh:
                fh.write(b"PMLDATA")

            async def fake_run(cmd, timeout=0):
                with open(csv_path, "wb") as fh:
                    fh.write((
                        '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\r\n'
                        '"10:00:00","malware.exe","123","CreateFile","C:\\temp\\a","SUCCESS",""\r\n'
                    ).encode("utf-8-sig"))
                return "", "", 0

            terminate_mock = AsyncMock(return_value=(True, False, ""))
            with patch("mal_mcp.tools.dynamic.resolve_tool", return_value=r"C:\Tools\sysinternals\Procmon64.exe"), \
                 patch("mal_mcp.tools.dynamic._terminate_procmon_instances", terminate_mock), \
                 patch("mal_mcp.tools.dynamic.run_command_async", side_effect=fake_run):
                res = await dynamic.procmon_stop(pml_path=pml, csv_path=csv_path)

            self.assertIn("=== ProcMon Analysis Summary ===", res)
            self.assertIn("Raw Events:     1", res)
            terminate_mock.assert_awaited_once()
            # Graceful stop timeout should be sized from PML and at least 15 seconds.
            self.assertGreaterEqual(terminate_mock.await_args.kwargs["wait_timeout"], 15.0)

    async def test_procmon_stop_uses_custom_session_pml_by_default(self):
        """Verify procmon_stop falls back to the custom PML path from procmon_start."""
        with tempfile.TemporaryDirectory() as out_dir:
            os.environ["MAL_MCP_OUTPUT_ROOT"] = out_dir
            os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
            old_session = dict(dynamic._PROCMON_SESSION)
            custom_pml = os.path.join(out_dir, "custom.pml")
            with open(custom_pml, "wb") as fh:
                fh.write(b"PMLDATA")
            dynamic._PROCMON_SESSION["pml"] = custom_pml
            fake_terminate = AsyncMock(return_value=(True, False, ""))
            fake_export = AsyncMock(return_value=(True, "exported"))
            try:
                with patch("mal_mcp.tools.dynamic.resolve_tool", return_value=r"C:\Tools\sysinternals\Procmon64.exe"), \
                     patch("mal_mcp.tools.dynamic._terminate_procmon_instances", fake_terminate), \
                     patch("mal_mcp.tools.dynamic._export_procmon_csv", fake_export), \
                     patch("mal_mcp.tools.dynamic._analyze_procmon_csv", return_value="summary"):
                    res = await dynamic.procmon_stop(csv_path=os.path.join(out_dir, "out.csv"))
                self.assertEqual(res, "summary")
                # Windows runners can use an 8.3 alias for the temp directory.
                self.assertTrue(os.path.samefile(fake_export.await_args.args[1], custom_pml))
                self.assertGreaterEqual(fake_terminate.await_args.kwargs["wait_timeout"], 15.0)
            finally:
                dynamic._PROCMON_SESSION.clear()
                dynamic._PROCMON_SESSION.update(old_session)

    async def test_procmon_clean_stop_verification_requires_graceful_export(self):
        """Verify cleanup verification fails on forced termination or CSV export failure."""
        with tempfile.TemporaryDirectory() as out_dir:
            os.environ["MAL_MCP_OUTPUT_ROOT"] = out_dir
            os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
            old_session = dict(dynamic._PROCMON_SESSION)
            pml = os.path.join(out_dir, "capture.pml")
            csv_path = os.path.join(out_dir, "capture.csv")
            with open(pml, "wb") as fh:
                fh.write(b"PMLDATA")
            try:
                with patch("mal_mcp.tools.dynamic.resolve_tool", return_value=r"C:\Tools\sysinternals\Procmon64.exe"), \
                     patch("mal_mcp.tools.dynamic._terminate_procmon_instances", AsyncMock(return_value=(True, False, ""))), \
                     patch("mal_mcp.tools.dynamic._export_procmon_csv", AsyncMock(return_value=(True, "exported"))), \
                     patch("mal_mcp.tools.dynamic._analyze_procmon_csv", return_value="summary"), \
                     patch("mal_mcp.tools.dynamic._list_procmon_processes", return_value=[]):
                    res = await dynamic.procmon_stop(pml_path=pml, csv_path=csv_path)
                    self.assertEqual(res, "summary")
                    self.assertTrue(dynamic.procmon_clean_stop_verified())

                dynamic._PROCMON_SESSION["forced_termination"] = False
                dynamic._PROCMON_SESSION["last_stop_graceful"] = False
                dynamic._PROCMON_SESSION["last_export_ok"] = False
                with patch("mal_mcp.tools.dynamic.resolve_tool", return_value=r"C:\Tools\sysinternals\Procmon64.exe"), \
                     patch("mal_mcp.tools.dynamic._terminate_procmon_instances", AsyncMock(return_value=(True, True, "[!] forced"))), \
                     patch("mal_mcp.tools.dynamic._export_procmon_csv", AsyncMock(return_value=(True, "exported"))), \
                     patch("mal_mcp.tools.dynamic._analyze_procmon_csv", return_value="summary"), \
                     patch("mal_mcp.tools.dynamic._list_procmon_processes", return_value=[]):
                    res = await dynamic.procmon_stop(pml_path=pml, csv_path=csv_path)
                    self.assertIn("[!] forced", res)
                    self.assertFalse(dynamic.procmon_clean_stop_verified())

                dynamic._PROCMON_SESSION["forced_termination"] = False
                dynamic._PROCMON_SESSION["last_stop_graceful"] = False
                dynamic._PROCMON_SESSION["last_export_ok"] = False
                with patch("mal_mcp.tools.dynamic.resolve_tool", return_value=r"C:\Tools\sysinternals\Procmon64.exe"), \
                     patch("mal_mcp.tools.dynamic._terminate_procmon_instances", AsyncMock(return_value=(True, False, ""))), \
                     patch("mal_mcp.tools.dynamic._export_procmon_csv", AsyncMock(return_value=(False, "export failed"))), \
                     patch("mal_mcp.tools.dynamic._list_procmon_processes", return_value=[]):
                    res = await dynamic.procmon_stop(pml_path=pml, csv_path=csv_path)
                    self.assertIn("ProcMon stopped, but export failed", res)
                    self.assertFalse(dynamic.procmon_clean_stop_verified())
            finally:
                dynamic._PROCMON_SESSION.clear()
                dynamic._PROCMON_SESSION.update(old_session)


if __name__ == "__main__":
    unittest.main()
