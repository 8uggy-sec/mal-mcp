"""Offline fixtures for report integrity and attribution. No live targets or captures."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

from mal_mcp.reporting import RunReport, result_status
from mal_mcp.security import wrap_untrusted_data
from mal_mcp.tools import dynamic, playbooks, script_review, static, vbs
from mal_mcp.tools.indicators import analyze_strings


class EvidenceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.output = self.root / "reports"
        self.sample = self.root / "fixture.bin"
        self.sample.write_bytes(b"MZ benign test fixture")
        env = patch.dict(os.environ, {
            "MAL_MCP_OUTPUT_ROOT": str(self.output),
            "MAL_MCP_SAMPLE_ROOT": str(self.root),
            "MAL_MCP_ENABLE_DYNAMIC": "0",
            "MAL_MCP_ENABLE_SHELL": "0",
        })
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("MAL_MCP_YARA_RULES", None)

    def read_report(self):
        files = list(self.output.glob("runs/*/report.json"))
        self.assertEqual(len(files), 1)
        data = json.loads(files[0].read_text(encoding="utf8"))
        text = files[0].with_suffix(".txt").read_text(encoding="utf8")
        return data, text

    def test_standalone_redacts_before_preview_and_persistence(self):
        body = "prefix\npassword=do-not-store\n" + "X" * 30000 + "LAST"
        preview = wrap_untrusted_data(body, max_chars=12)
        saved, = (self.output / "evidence").glob("*.txt")
        self.assertIn(str(saved), preview)
        text = saved.read_text(encoding="utf8")
        self.assertTrue(text.endswith("LAST"))
        self.assertIn("[REDACTED]", text)
        self.assertNotIn("do-not-store", text + preview)

    def test_save_failure_never_claims_success(self):
        with patch("pathlib.Path.open", side_effect=OSError("storage unavailable")):
            preview = wrap_untrusted_data("long output", max_chars=3)
            self.assertIn("could not be saved", preview)
            report = RunReport("test", "fixture")
            report.add("stage", "ok")
            preview = report.save(self.output)
            self.assertIn("Report status: partial", preview)
            self.assertNotIn("Saved:", preview)

    def test_one_missing_report_updates_every_surviving_format(self):
        for denied, survivor in (("report.txt", "report.json"), ("report.json", "report.txt")):
            with self.subTest(denied=denied):
                directory = self.output / denied
                directory.mkdir(parents=True)
                (directory / denied).write_text("prior evidence", encoding="utf8")
                report = RunReport("test", "fixture")
                report.add("stage", "ok")
                preview = report.save(directory)
                self.assertEqual(result_status(preview), "partial")
                self.assertIn(f"Could not save {denied}", preview)
                self.assertNotIn(f"Saved: {directory / denied}", preview)
                self.assertEqual((directory / denied).read_text(encoding="utf8"), "prior evidence")
                saved = (directory / survivor).read_text(encoding="utf8")
                if survivor.endswith(".json"):
                    self.assertEqual(json.loads(saved)["status"], "partial")
                else:
                    self.assertEqual(result_status(saved), "partial")
                self.assertIn(f"Could not save {denied}", saved)

    def test_json_write_error_removes_incomplete_file_and_keeps_text(self):
        self.output.mkdir()
        report = RunReport("test", "fixture")
        report.add("stage", "ok")

        def interrupted_write(data, stream, **kwargs):
            stream.write("{")
            raise OSError("simulated storage failure")

        with patch("mal_mcp.reporting.json.dump", side_effect=interrupted_write):
            preview = report.save(self.output)
        self.assertEqual(result_status(preview), "partial")
        self.assertFalse((self.output / "report.json").exists())
        text = (self.output / "report.txt").read_text(encoding="utf8")
        self.assertEqual(result_status(text), "partial")
        self.assertIn("Could not save report.json", text)

    def test_export_error_does_not_upgrade_failed_analysis(self):
        self.output.mkdir()
        (self.output / "report.txt").write_text("prior evidence", encoding="utf8")
        report = RunReport("test", "fixture")
        report.add("stage", "[-] Analysis failed")
        preview = report.save(self.output)
        self.assertEqual(result_status(preview), "failed")
        saved = json.loads((self.output / "report.json").read_text(encoding="utf8"))
        self.assertEqual(saved["status"], "failed")
        self.assertIn("report.txt", saved["write_errors"][0])

    async def test_static_report_keeps_tail_and_stage_status(self):
        blob = "password=secret-value\n" + "X" * 50000 + "LAST-LINE"
        with patch.object(static, "resolve_tool", return_value="fake"), \
             patch.object(static, "run_command_async", AsyncMock(return_value=(blob, "", 0))), \
             patch.object(playbooks, "die_analyze", AsyncMock(return_value="[-] Tool Unavailable: DIE")), \
             patch.object(playbooks, "sigcheck_analyze", AsyncMock(side_effect=OSError("failed"))), \
             patch.object(playbooks, "pe_info", AsyncMock(return_value="[-] Skipped: unsupported fixture")), \
             patch.object(static, "_DEFAULT_RULE_DIRS", ()):
            preview = await playbooks.triage_full(str(self.sample))
        data, text = self.read_report()
        self.assertEqual(data["status"], "partial")
        self.assertIn("Preview truncated", preview)
        self.assertIn("YARA=ok", preview)
        self.assertEqual(len(data["stages"]), 8)
        self.assertTrue(all(stage["elapsed_ms"] >= 0 for stage in data["stages"]))
        self.assertIn("Elapsed: Hashes=", text)
        stages = {s["name"]: s for s in data["stages"]}
        self.assertEqual(stages["DIE"]["status"], "unavailable")
        self.assertEqual(stages["Signature"]["status"], "failed")
        self.assertEqual(stages["PE"]["status"], "skipped")
        self.assertIn("LAST-LINE", stages["FLOSS"]["output"])
        self.assertIn("LAST-LINE", text)
        self.assertNotIn("secret-value", text + preview + json.dumps(data))
        self.assertFalse((self.output / "evidence").exists())

    async def test_text_script_binary_checks_do_not_start_external_tools(self):
        with patch.object(static, "resolve_tool") as resolve, patch.object(static.pefile, "PE") as parse:
            for suffix, encoding in ((".VBS", "utf-8"), (".vbs", "utf-16"), (".ps1", "utf-8-sig")):
                script = self.root / ("fixture" + suffix)
                script.write_text("' harmless comment", encoding=encoding)
                for tool in (static.capa_analyze, static.floss_extract_strings, static.pe_info, static.entropy_analysis):
                    with self.subTest(suffix=suffix, encoding=encoding, tool=tool.__name__):
                        result = await tool(str(script))
                        self.assertEqual(result_status(result), "not_applicable")
                        self.assertIn("strings_extract", result)
            resolve.assert_not_called()
            parse.assert_not_called()
        self.assertEqual(result_status(await static.capa_analyze(str(self.root / "missing.vbs"))), "failed")

    async def test_binary_renamed_to_script_still_reaches_capa(self):
        runner = AsyncMock(return_value=("mock capability", "", 0))
        with patch.object(static, "resolve_tool", return_value="fake"), patch.object(static, "run_command_async", runner):
            for contents in (b"MZ" + b"A" * 200, b"\x7fELF" + b"B" * 200, bytes(range(256))):
                file = self.root / "disguised.vbs"
                file.write_bytes(contents)
                result = await static.capa_analyze(str(file))
                self.assertEqual(result_status(result), "ok")
        self.assertEqual(runner.await_count, 3)

    async def test_script_triage_uses_strings_and_respects_custom_yara(self):
        script = self.root / "demo.vbs"
        script.write_text("' harmless comment", encoding="utf8")
        with patch.object(static, "_DEFAULT_RULE_DIRS", ()), patch.multiple(
            playbooks, sigcheck_analyze=AsyncMock(return_value="unsigned"), die_analyze=AsyncMock(return_value="text"),
            strings_extract=AsyncMock(return_value="harmless comment"),
        ):
            preview = await playbooks.triage_full(str(script))
        data, text = self.read_report()
        self.assertEqual(data["status"], "ok")
        stages = {stage["name"]: stage["status"] for stage in data["stages"]}
        self.assertEqual(stages["Strings"], "ok")
        self.assertEqual(stages["VBScript"], "ok")
        self.assertEqual(stages["olevba"], "ok")
        for name in ("CAPA", "FLOSS", "PE", "Entropy", "YARA"):
            self.assertEqual(stages[name], "not_applicable")
            self.assertIn(f"{name}=not_applicable", text)
            self.assertIn(f"{name}=not_applicable", preview)
        rule = 'rule demo { condition: true }'
        self.assertIn("Total Matches: 1", await static.yara_scan(str(script), rule_string=rule))

    async def test_script_ioc_coverage_preserves_real_failures(self):
        script = self.root / "demo.vbs"
        script.write_text("' harmless comment", encoding="utf8")
        with patch.object(playbooks, "sigcheck_analyze", AsyncMock(return_value="unsigned")), \
             patch.object(playbooks, "strings_extract", AsyncMock(side_effect=[
                 "https://docs.example/hello", "[-] Timeout: STRINGS EXTRACTION",
             ])):
            for expected in ("ok", "partial"):
                path = self.output / f"{expected}.md"
                preview = await playbooks.generate_ioc_report(str(script), str(path))
                self.assertEqual(result_status(preview), expected)
                text = path.read_text(encoding="utf8")
                self.assertIn(f"Report status: {expected}", text)
                self.assertIn("PE=not_applicable, CAPA=not_applicable", text)
                self.assertIn("VBScript", text)
                if expected == "ok":
                    self.assertIn("hxxps://docs[.]example/hello", text)
                else:
                    self.assertIn("Strings=timeout", text)

    async def test_vbs_ioc_report_surfaces_unreviewed_reference_first(self):
        script = self.root / "demo.vbs"
        script.write_text(
            "On Error Resume Next\n"
            'Set fixture = CreateObject("WScript.Shell")\n'
            '\n'
            'fixture.Run("PowerShell -File \'C:\\Example Folder\\demo.ps1\'"),0\n',
            encoding="utf-16",
        )
        path = self.output / "review.md"
        with patch.multiple(
            playbooks, sigcheck_analyze=AsyncMock(return_value="unsigned"),
            strings_extract=AsyncMock(return_value="shortened extractor output"),
        ), patch.object(static, "run_command_async") as runner:
            preview = await playbooks.generate_ioc_report(str(script), str(path))
        runner.assert_not_called()
        self.assertEqual(result_status(preview), "partial")
        report = path.read_text(encoding="utf-8")
        self.assertLess(report.index("VBScript findings"), report.index("No literal URLs"))
        for content in (report, preview):
            self.assertIn("VBScript=partial", content)
            self.assertIn(r"Line 4 references C:\Example Folder\demo.ps1", content)
            self.assertIn("hidden window", content)
            self.assertIn("created on line 2", content)
            self.assertIn("Line 1 directs", content)
            self.assertIn("network behavior remain unverified", content)

    def test_vbs_review_ignores_comments_other_objects_and_echoed_commands(self):
        for statement in (
            "' sh.Run \"PowerShell C:\\Examples\\demo.ps1\"",
            "Rem sh.Run \"PowerShell C:\\Examples\\demo.ps1\"",
            'other.Run "PowerShell C:\\Examples\\demo.ps1"',
            'sh.Run "echo C:\\Windows\\PowerShell.exe C:\\Examples\\demo.ps1"',
            'Set sh = Nothing\nsh.Run "PowerShell C:\\Examples\\demo.ps1"',
        ):
            text = 'Set sh = CreateObject("WScript.Shell")\n' + statement
            result = script_review._review_lines(text, False)
            self.assertEqual(result_status(result), "ok")
            self.assertNotIn("Line 2 references", result)
            self.assertNotIn("requests a PowerShell", result)

    async def test_vbs_source_limit_marks_partial(self):
        script = self.root / "demo.vbs"
        script.write_text("' fixture comment\n" * 10, encoding="utf8")
        with patch.object(script_review, "_MAX_BYTES", 25):
            output = await script_review.review_vbscript(str(script))
        self.assertEqual(result_status(output), "partial")
        self.assertIn("limit", output)

    async def test_olevba_static_review_and_report(self):
        script = self.root / "example.vbs"
        script.write_text('Set shell = CreateObject("WScript.Shell")\n', encoding="utf8")
        observed = await vbs.vbs_analyze(str(script))
        self.assertEqual(result_status(observed), "ok")
        self.assertIn("WScript.Shell", observed)
        self.assertEqual(result_status(await vbs.vbs_analyze(str(self.sample))), "not_applicable")
        with patch.object(playbooks, "sigcheck_analyze", AsyncMock(return_value="unsigned")):
            preview = await playbooks.generate_ioc_report(str(script))
        self.assertIn("olevba=ok", preview)
        report, = self.output.glob("runs/*/example_ioc_report.md")
        self.assertIn("## olevba findings", report.read_text(encoding="utf8"))

    async def test_nonzero_exit_even_with_output_is_failure(self):
        with patch.object(static, "resolve_tool", return_value="fake"), \
             patch.object(static, "run_command_async", AsyncMock(return_value=("partial", "oops", 2))):
            result = await static.capa_analyze(str(self.sample))
        self.assertEqual(result_status(result), "failed")
        self.assertIn("partial", result)
        self.assertEqual(result_status("=== BEGIN UNTRUSTED DATA ===\nError: sample string"), "ok")

    async def test_sigcheck_unsigned_needs_an_unambiguous_result(self):
        unsigned = "fixture.bin:\r\n\tVerified:\tUnsigned\r\n"
        for stdout, stderr, code, status in (
            (unsigned, "", 1, "ok"), (unsigned, "read error", 1, "failed"),
            (unsigned, "", 2, "failed"), ("Description: Unsigned", "", 1, "failed"),
            (unsigned + "Verified: Signed", "", 1, "failed"), ("Verified: Signed", "", 0, "ok"),
        ):
            with patch.object(static, "resolve_tool", return_value="fake"), \
                 patch.object(static, "run_command_async", AsyncMock(return_value=(stdout, stderr, code))):
                result = await static.sigcheck_analyze(str(self.sample))
            self.assertEqual(result_status(result), status)
            if status == "ok" and code == 1:
                self.assertIn("exit code 1", result)

    async def test_configurable_static_timeouts(self):
        runner = AsyncMock(return_value=("", "Command timed out after 22 seconds", -1))
        with patch.object(static, "resolve_tool", return_value="fake"), \
             patch.object(static, "run_command_async", runner):
            for name, function in (("FLOSS", static.floss_extract_strings), ("CAPA", static.capa_analyze)):
                key = f"MAL_MCP_{name}_TIMEOUT"
                os.environ[key] = "22"
                result = await function(str(self.sample))
                self.assertEqual(runner.await_args.kwargs["timeout"], 22)
                self.assertEqual(result_status(result), "timeout")
                for invalid in ("0", "-2", "abc", "1801"):
                    os.environ[key] = invalid
                    with self.assertRaises(ValueError):
                        await function(str(self.sample))
        self.assertEqual(runner.await_count, 2)

    def test_indicator_context_and_defanging(self):
        data = analyze_strings(
            "type:.eq.net/http vendor/example.org/package symbol.8.8.8.8 1.2.3.4.5 "
            "http://MergedTokens https://schemas.microsoft.com/a "
            "HTTPS://demo:secret@site.example/path 1.1.1.1:53 api.example.net"
        )["iocs"]
        self.assertEqual(data["ipv4"], ["1.1.1[.]1"])
        self.assertEqual(data["domains"], ["api[.]example[.]net", "site[.]example"])
        self.assertEqual(data["urls"], ["hxxps://[REDACTED]@site[.]example/path"])

    async def test_missing_strings_is_unknown_and_other_checks_survive(self):
        with patch.multiple(
            playbooks, sigcheck_analyze=AsyncMock(return_value="signed"), pe_info=AsyncMock(return_value="pe"),
            capa_analyze=AsyncMock(side_effect=OSError("missing file")),
            strings_extract=AsyncMock(return_value="[-] Timeout: STRINGS EXTRACTION"),
        ):
            preview = await playbooks.generate_ioc_report(str(self.sample))
        self.assertEqual(result_status(preview), "partial")
        report, = self.output.glob("runs/*/fixture_ioc_report.md")
        text = report.read_text(encoding="utf-8")
        self.assertIn("CAPA=failed, Strings=timeout", text)
        self.assertIn("indicators were not assessed", text)
        self.assertIn("SHA256:", text)
        self.assertNotIn("No matches", text)

    async def test_failed_ioc_inputs_agree_with_saved_status(self):
        with patch.multiple(
            playbooks, get_file_hash=AsyncMock(side_effect=OSError("unreadable")),
            sigcheck_analyze=AsyncMock(return_value="[-] Tool unavailable"),
            pe_info=AsyncMock(return_value="[-] analysis failed"),
            capa_analyze=AsyncMock(side_effect=asyncio.TimeoutError),
            strings_extract=AsyncMock(return_value="[-] Tool unavailable"),
        ):
            preview = await playbooks.generate_ioc_report(str(self.sample))
        self.assertEqual(result_status(preview), "failed")
        report, = self.output.glob("runs/*/fixture_ioc_report.md")
        body = report.read_text(encoding="utf-8")
        self.assertIn("Report status: failed", body)
        self.assertIn("CAPA=timeout", body)

    async def test_yara_precedence_invalid_rules_and_duplicate_basenames(self):
        with patch.object(static, "_DEFAULT_RULE_DIRS", ()):
            result = await static.yara_scan(str(self.sample))
            self.assertIn("bundled PE baseline", result)
            self.assertIn("Total Matches: 0", result)
        rules = self.root / "rules"
        os.environ["MAL_MCP_YARA_RULES"] = str(rules)
        self.assertEqual(result_status(await static.yara_scan(str(self.sample))), "failed")
        for sub in ("one", "two"):
            (rules / sub).mkdir(parents=True)
            (rules / sub / "same.yar").write_text(f"rule {sub} {{ condition: true }}", encoding="ascii")
        result = await static.yara_scan(str(self.sample))
        self.assertIn("Total Matches: 2", result)
        broken = rules / "bad.yar"
        broken.write_text("invalid rule", encoding="ascii")
        self.assertEqual(result_status(await static.yara_scan(str(self.sample))), "failed")
        inline = await static.yara_scan(str(self.sample), rule_string="rule check { condition: true }")
        self.assertIn("Total Matches: 1", inline)

    def test_full_csv_pid_scope_and_trailing_event(self):
        path = self.root / "export.csv"
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            stream.write("PID,Operation,Process Name\n")
            stream.write("55,WriteFile,same.exe\n" * 100000)
            stream.write("56,RegSetValue,same.exe\n57,TCP Send,child.exe\n57,UDP Receive,child.exe\n")
            stream.write("invalid\n")
        summary = dynamic._analyze_procmon_csv(str(path), "test.pml", tracked_pids={56, 57})
        self.assertIn("Raw Events:     100004", summary)
        self.assertIn("Registry Operations: 1", summary)
        self.assertIn("File Operations:     0", summary)
        self.assertIn("TCP 1, UDP 1", summary)
        self.assertIn("100000 outside PID set", summary)
        self.assertIn("1 malformed", summary)
        self.assertEqual(result_status(summary), "partial")

    def test_utf16_and_incomplete_exports(self):
        path = self.root / "export.csv"
        path.write_text("Time,Process Name,PID,Operation\n0,other.exe,3,RegOpenKey\n", encoding="utf-16")
        summary = dynamic._analyze_procmon_csv(str(path), "test.pml", tracked_pids={1})
        self.assertEqual(result_status(summary), "partial")
        path.write_text("bad,header\n", encoding="utf8")
        self.assertEqual(result_status(dynamic._analyze_procmon_csv(str(path), "test.pml")), "failed")

    async def test_snapshot_comparison_keeps_key_context_and_missing_sources(self):
        self.output.mkdir()
        for phase in ("before", "after"):
            path = self.output / f"reg_hkcu_{phase}.reg"
            path.write_text(f'Windows Registry Editor Version 5.00\n[HKCU\\{phase}]\n"x"="same"\n', encoding="utf-16")
        diff = await dynamic.regshot_snapshot("compare", workspace_dir=str(self.output))
        self.assertEqual(result_status(diff), "partial")
        self.assertIn("HKLM RunOnce: unavailable", diff)
        self.assertIn('[+ADDED] [HKCU\\after] "x"="same"', diff)
        self.assertIn('[-REMOVED] [HKCU\\before] "x"="same"', diff)

    async def test_disabled_and_failed_capture_never_launch(self):
        with patch.object(playbooks, "launch_process_in_job") as launch, \
             patch.object(playbooks, "procmon_start", AsyncMock(return_value="[-] Tool Unavailable: capture")):
            result = await playbooks.execute_with_monitoring(str(self.sample))
            self.assertEqual(result_status(result), "skipped")
            os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
            result = await playbooks.execute_with_monitoring(str(self.sample))
            self.assertEqual(result_status(result), "failed")
            launch.assert_not_called()

    async def test_mocked_capture_covers_scan_and_cleanup(self):
        events = []
        proc = Mock(pid=101)
        os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"

        async def start(output_path):
            events.append("start")
            Path(output_path).write_bytes(b"synthetic")
            return "=== ProcMon Started ==="

        async def memory(**kwargs):
            events.append("scan")
            raise asyncio.TimeoutError

        async def stop(**kwargs):
            events.append("stop")
            self.assertEqual(kwargs["tracked_pids"], {101, 102})
            return "counts"

        def terminate(*args, **kwargs):
            events.append("terminate")
            return [101, 102], []

        with patch.multiple(
            playbooks,
            procmon_start=start,
            procmon_stop=stop,
            procmon_clean_stop_verified=lambda: True,
            regshot_snapshot=AsyncMock(return_value="snapshot"),
            launch_process_in_job=Mock(return_value=(proc, 777)),
            get_process_tree_info=Mock(return_value=[{"pid": 102, "name": "child.exe"}]),
            hollows_hunter_scan=memory,
            kill_process_tree=terminate,
            close_job_object=Mock(),
            detect_dropped_files=AsyncMock(return_value="host changes"),
        ), patch.object(playbooks.psutil, "pid_exists", return_value=False):
            result = await playbooks.behavioral_full(str(self.sample), duration=1)
        self.assertEqual(events, ["start", "scan", "terminate", "stop"])
        data, text = self.read_report()
        self.assertIn("Memory=failed", result)
        self.assertEqual(data["status"], "partial")
        self.assertTrue(all(data["cleanup"].values()))
        self.assertIn("counts", text)
        self.assertIn("Recent file changes [ok, host]", text)

    async def test_full_capture_uses_remaining_window_after_short_memory_scan(self):
        os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"
        now = 0.0
        cleanup_times = []

        async def start(output_path):
            Path(output_path).write_bytes(b"synthetic")
            return "=== ProcMon Started ==="

        async def sleep(seconds):
            nonlocal now
            now += seconds

        async def memory(**kwargs):
            await sleep(1.0)
            return "mock scan"

        def terminate(*args, **kwargs):
            cleanup_times.append(now)
            return [101], []

        def observe(pid):
            return [{"pid": 102, "name": "late child"}] if now >= 27 else []

        with patch.multiple(
            playbooks,
            time=Mock(monotonic=lambda: now),
            procmon_start=start,
            procmon_stop=AsyncMock(return_value="counts"),
            procmon_clean_stop_verified=lambda: True,
            regshot_snapshot=AsyncMock(return_value="snapshot"),
            launch_process_in_job=Mock(return_value=(Mock(pid=101), 777)),
            get_process_tree_info=observe,
            hollows_hunter_scan=memory,
            kill_process_tree=terminate,
            close_job_object=Mock(),
            detect_dropped_files=AsyncMock(return_value="no changes"),
        ), patch.object(playbooks.asyncio, "sleep", sleep), \
             patch.object(playbooks.psutil, "pid_exists", return_value=False):
            preview = await playbooks.behavioral_full(str(self.sample), duration=30)
        self.assertEqual(cleanup_times, [30.0])
        self.assertEqual(result_status(preview), "ok")
        data, text = self.read_report()
        self.assertIn("late child", text)
        self.assertIn("30.00s elapsed", text)
        self.assertTrue(all(data["cleanup"].values()))

    async def test_verifier_marks_incomplete_checks(self):
        from scripts import verify_all_tools as verify

        with patch.object(verify, "results", []), patch("builtins.print"):
            for msg, expected in (
                ("[-] Tool Unavailable: example", "UNAVAILABLE"),
                ("[-] Security Refusal: blocked", "FAIL"),
                ("[-] Timeout: CAPA", "FAIL"),
                ("[i] Not applicable: example", "SKIP"),
                ("Error: Refused. Feature 'EXAMPLE' is disabled", "SKIP"),
                ("Report status: partial", "WARN"),
                ("Report status: ok", "PASS"),
                (None, "FAIL"),
            ):
                await verify.run_test("test", "fixture", AsyncMock(return_value=msg)())
                self.assertEqual(verify.results[-1]["status"], expected)

    async def test_early_exit_and_cleanup_on_cancellation(self):
        events = []
        started = asyncio.Event()
        os.environ["MAL_MCP_ENABLE_DYNAMIC"] = "1"

        async def start(output_path):
            Path(output_path).write_bytes(b"synthetic")
            return "=== ProcMon Started ==="

        async def stop(**kwargs):
            events.append("stop")
            return "counts"

        def terminate(*args, **kwargs):
            events.append("terminate")
            return [42], []

        def observe(pid):
            started.set()
            return []

        with patch.multiple(
            playbooks,
            procmon_start=start,
            procmon_stop=stop,
            procmon_clean_stop_verified=lambda: True,
            launch_process_in_job=Mock(return_value=(Mock(pid=42), 789)),
            get_process_tree_info=observe,
            kill_process_tree=terminate,
            close_job_object=Mock(),
            detect_dropped_files=AsyncMock(return_value="no changes"),
        ), patch.object(playbooks.psutil, "pid_exists", return_value=False):
            task = asyncio.create_task(playbooks.execute_with_monitoring(str(self.sample)))
            await asyncio.wait_for(started.wait(), timeout=5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(events, ["terminate", "stop"])
        self.assertFalse(playbooks._DYNAMIC_LOCK.locked())

    async def test_recent_file_changes_not_attributed_to_the_target(self):
        records = self.root / "records"
        records.mkdir()
        for i in range(45):
            (records / f"record{i}.dat").write_bytes(b"benign")
        result = await dynamic.detect_dropped_files(60, [str(records)], include_all=True)
        self.assertIn("unrelated processes", result)
        self.assertEqual(result.count("SHA256:"), 45)

    async def test_ioc_report_flags_missing_inputs_and_reads_late_strings(self):
        with patch.multiple(
            playbooks,
            sigcheck_analyze=AsyncMock(return_value="signed"),
            pe_info=AsyncMock(return_value="pe info"),
            capa_analyze=AsyncMock(return_value="[-] Tool Unavailable: CAPA"),
            strings_extract=AsyncMock(return_value="lines\n" * 6000 + "https://demo.example.com"),
        ):
            result = await playbooks.generate_ioc_report(str(self.sample))
        self.assertEqual(result_status(result), "partial")
        path, = self.output.glob("runs/*/fixture_ioc_report.md")
        self.assertIn(str(path), result)
        report = path.read_text(encoding="utf8")
        self.assertIn("CAPA=unavailable", report)
        self.assertIn("example[.]com", report)

    async def test_ioc_reports_preserve_same_stem_and_explicit_destinations(self):
        other = self.sample.with_suffix(".txt")
        other.write_bytes(b"Another harmless document")
        explicit = self.output / "review.md"
        with patch.multiple(
            playbooks,
            sigcheck_analyze=AsyncMock(return_value="signature"),
            pe_info=AsyncMock(return_value="file details"),
            capa_analyze=AsyncMock(return_value="capabilities"),
            strings_extract=AsyncMock(return_value="fixture"),
        ):
            for source in (self.sample, other, self.sample):
                preview = await playbooks.generate_ioc_report(str(source))
                self.assertEqual(result_status(preview), "ok")
            paths = list(self.output.glob("runs/*/fixture_ioc_report.md"))
            self.assertEqual(len(paths), 3)
            saved = [path.read_text(encoding="utf8").lower() for path in paths]
            for source, count in ((self.sample, 2), (other, 1)):
                digest = hashlib.sha256(source.read_bytes()).hexdigest()
                self.assertEqual(sum(digest in doc for doc in saved), count)
            first = await playbooks.generate_ioc_report(str(self.sample), str(explicit))
            self.assertIn(str(explicit), first)
            original = explicit.read_bytes()
            second = await playbooks.generate_ioc_report(str(other), str(explicit))
            self.assertEqual(result_status(second), "failed")
            self.assertIn("already exists", second)
            self.assertEqual(explicit.read_bytes(), original)
