"""Automated composite playbooks for malware analysis and triage on Flare-VM."""

import asyncio
import csv
import io
import os
import shlex
import time
from typing import Optional, Union
import psutil

from ..config import resolve_tool
from ..helpers import (
    run_command_async,
    run_powershell_async,
    safe_truncate,
    get_process_tree_info,
    kill_process_tree,
    close_job_object,
    launch_process_in_job,
    get_run_temp_dir,
)
from ..reporting import RunReport, analysis_status, result_status, write_new_text
from ..security import (
    collect_full_output,
    feature_enabled,
    require_sample_file,
    validate_dynamic_target,
    validate_output_path,
    wrap_untrusted_data,
    redact_credentials,
)

from .system import get_file_hash
from .static import (
    die_analyze,
    entropy_analysis,
    capa_analyze,
    floss_extract_strings,
    yara_scan,
    pe_info,
    sigcheck_analyze,
    strings_extract
)
from .dynamic import procmon_start, procmon_stop, procmon_clean_stop_verified, regshot_snapshot, detect_dropped_files
from .formats import text_script_type
from .indicators import analyze_strings, defang_text as _defang_text, extract_capa_ttps
from .script_review import review_vbscript
from .vbs import vbs_analyze
from .injection import hollows_hunter_scan, unpack_detect_and_try_structured

_DYNAMIC_LOCK = asyncio.Lock()


async def _run_checks(file_path, checks):
    """Keep a failed check isolated and time each stage before rendering evidence."""
    for name, analyze, options in checks:
        start = time.perf_counter()
        with collect_full_output():
            try:
                output = await analyze(file_path, **options)
            except asyncio.TimeoutError:
                output = f"[-] Timeout: {name}"
            except Exception as exc:
                output = f"[-] {name} failed: {exc}"
        yield name, output, round((time.perf_counter() - start) * 1000)


async def triage_full(file_path: str) -> str:
    """Run static triage with additional printable strings for recognized text scripts."""
    try:
        target = require_sample_file(file_path, allow_output_root=True)
        script = text_script_type(target)
        file_path = str(target)
    except Exception as e:
        return f"[-] Security Refusal: {e}"

    run_dir = get_run_temp_dir("static")
    report = RunReport("FLARE-VM FULL STATIC TRIAGE REPORT", file_path)
    stages = [
        ("Hashes", get_file_hash, {}),
        ("Signature", sigcheck_analyze, {}),
        ("PE", pe_info, {}),
        ("DIE", die_analyze, {}),
        ("Entropy", entropy_analysis, {}),
        ("CAPA", capa_analyze, {}),
        ("FLOSS", floss_extract_strings, {"min_length": 6}),
        ("YARA", yara_scan, {}),
    ]
    if script:
        stages.append(("Strings", strings_extract, {"min_length": 4}))
    if script == "script:vbs":
        stages.extend((
            ("VBScript", review_vbscript, {}),
            ("olevba", vbs_analyze, {}),
        ))
    async for name, output, elapsed_ms in _run_checks(file_path, stages):
        report.add(name, output, elapsed_ms=elapsed_ms)
    return report.save(run_dir)


async def execute_with_monitoring(
    executable: str, arguments: Optional[Union[list[str], str]] = None, duration: int = 30
) -> str:
    """Monitor a target with ProcMon and report recent host file changes separately."""
    return await _monitored_run(executable, arguments, duration, full=False)


async def behavioral_full(
    executable: str, arguments: Optional[Union[list[str], str]] = None, duration: int = 30
) -> str:
    """Include system snapshots and a host memory scan in the monitored run."""
    return await _monitored_run(executable, arguments, duration, full=True)


async def _observe(report, name, operation, scope="host"):
    """Keep a failed observation visible without skipping the remaining cleanup."""
    try:
        with collect_full_output():
            output = await operation
    except asyncio.TimeoutError:
        output = "[-] Observation timed out."
    except Exception as exc:
        output = f"[-] {name} failed: {exc}"
    report.add(name, output, scope=scope)
    return output


async def _monitored_run(executable, arguments, duration, *, full):
    if _DYNAMIC_LOCK.locked():
        return "[-] Refusal: Another dynamic analysis is already running. Concurrent sessions are forbidden for host stability."
    if not feature_enabled("MAL_MCP_ENABLE_DYNAMIC"):
        return "Error: Refused. Feature 'MAL_MCP_ENABLE_DYNAMIC' is disabled by default for security."

    async with _DYNAMIC_LOCK:
        try:
            executable = str(validate_dynamic_target(executable))
        except Exception as exc:
            return f"[-] Security Refusal: {exc}"

        duration = max(1, min(300, int(duration)))
        args = shlex.split(arguments, posix=False) if isinstance(arguments, str) else arguments or []
        prefix = "behav" if full else "exec_mon"
        run_dir = get_run_temp_dir(prefix)
        pml = str(run_dir / f"{prefix}_procmon.pml")
        csv_path = str(run_dir / f"{prefix}_procmon.csv")
        report = RunReport("Behavioral analysis" if full else "Execution with monitoring", executable)
        if full:
            await _observe(report, "Baseline", regshot_snapshot("before", workspace_dir=str(run_dir)))

        # Require a positive start response AND a new nonempty backing file.
        ready = await _observe(report, "Capture", procmon_start(output_path=pml))
        if not ready.startswith("=== ProcMon Started ==="):
            report.add("Execution", "[-] Skipped: ProcMon did not confirm readiness.", scope="target")
            return report.save(run_dir)

        target_proc = job_handle = None
        observed = {}
        start = time.monotonic()
        try:
            if not os.path.isfile(pml) or not os.path.getsize(pml):
                raise RuntimeError("ProcMon backing file missing or empty. Execution aborted.")
            target_proc, job_handle = launch_process_in_job(
                [executable] + [str(a) for a in args if str(a).strip()],
                job_handle=None, cwd=str(run_dir),
            )
            observed[target_proc.pid] = os.path.basename(executable)
            report.add("Execution", f"Target PID {target_proc.pid}, requested window {duration}s", scope="target")
            start = time.monotonic()
            deadline = start + duration
            reserve = (8 if duration >= 20 else 2) if full else 0

            async def observe_until(end: float) -> None:
                while True:
                    for item in get_process_tree_info(target_proc.pid):
                        observed[item["pid"]] = item["name"]
                    delay = end - time.monotonic()
                    if delay <= 0:
                        return
                    await asyncio.sleep(min(2.0, delay))

            await observe_until(deadline - reserve)

            if full:
                # Keep capturing through the scan. Its own events stay outside the PID set.
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    await _observe(report, "Memory", asyncio.wait_for(
                        hollows_hunter_scan(output_dir=str(run_dir / "hollows")), timeout=remaining,
                    ))
                else:
                    report.add("Memory", "[-] Skipped: observation window ended.", scope="host")
                # A quick or unavailable scan must not shorten the capture.
                await observe_until(deadline)
            report.add(
                "Observation window",
                f"{duration}s requested, {time.monotonic() - start:.2f}s elapsed",
                scope="observed PIDs",
            )
        except Exception as exc:
            report.add("Execution", f"[-] Execution failed: {exc}", scope="target")
        finally:
            # Terminate the supervised process tree before stopping capture. Never
            # let failure to export or summarize evidence delay target cleanup.
            terminated = target_proc is None
            if target_proc is not None:
                try:
                    _, remaining_pids = kill_process_tree(target_proc.pid, job_handle=job_handle, close_job=False)
                    terminated = not remaining_pids and not psutil.pid_exists(target_proc.pid)
                except Exception as exc:
                    report.add("Termination", f"[-] Termination failed: {exc}", scope="target")
                try:
                    target_proc.kill()
                except (OSError, psutil.Error):
                    pass
            if job_handle:
                close_job_object(job_handle)

            report.cleanup["target_terminated"] = terminated
            stop = asyncio.create_task(_observe(
                report, "ProcMon",
                procmon_stop(pml_path=pml, csv_path=csv_path, tracked_pids=set(observed)),
                scope="observed PIDs",
            ))
            try:
                await asyncio.shield(stop)
            except asyncio.CancelledError:
                await stop
                raise
            report.cleanup["capture_stopped_and_exported"] = procmon_clean_stop_verified()

        if observed:
            report.add("Process tree", "\n".join(f"PID {pid}: {name}" for pid, name in observed.items()),
                       scope="observed PIDs")
            if full:
                await _observe(report, "Post-execution snapshot", regshot_snapshot("after", workspace_dir=str(run_dir)))
                await _observe(report, "Registry and system changes", regshot_snapshot("compare", workspace_dir=str(run_dir)))
            await _observe(report, "Recent file changes", detect_dropped_files(
                since_seconds=int(time.monotonic() - start) + 1, include_all=True,
            ))
        return report.save(run_dir)


async def autoruns_analyze(filter_microsoft: bool = True, categories: str = "lste") -> str:
    """Run Sysinternals autorunsc.exe to enumerate autostart entries with non-Microsoft filtering and structured table output."""
    try:
        autoruns_path = resolve_tool("autorunsc")
    except FileNotFoundError:
        return "[-] Tool Unavailable: Sysinternals autorunsc.exe was not found on Flare-VM."
    cmd = [autoruns_path, "-accepteula", "-a", categories, "-c", "-nobanner"]
    if filter_microsoft:
        cmd.append("-m")

    stdout, stderr, code = await run_command_async(cmd, timeout=90)
    if not stdout and stderr:
        return f"Autoruns execution error:\n{stderr}"

    reader = csv.DictReader(io.StringIO(stdout))
    rows = list(reader)

    by_cat = {}
    for r in rows:
        entry = (r.get("Entry") or "").strip()
        img = (r.get("Image Path") or "").strip()
        if not entry and not img:
            continue
        cat = (r.get("Category") or "Other").strip()
        by_cat.setdefault(cat, []).append(r)

    filter_desc = "Non-Microsoft / Third-Party Only (-m)" if filter_microsoft else "All Entries (including Windows defaults)"
    res = [
        "=" * 65,
        "SYSINTERNALS AUTORUNS PERSISTENCE AUDIT",
        "=" * 65,
        f"Filter Mode: {filter_desc}",
        f"Categories:  {categories} (Logon, Services, Tasks, Explorer)",
        f"Total Flagged Items: {len(rows)}\n",
    ]

    if not rows:
        res.append("No third-party autostart entries found matching the specified filter.")
        return "\n".join(res)

    for cat, items in by_cat.items():
        res.append(f"### {cat} ({len(items)} items)")
        res.append("| Entry | Company / Signer | Image Path | Launch Command |")
        res.append("| :--- | :--- | :--- | :--- |")
        for item in items[:25]:
            entry_name = (item.get("Entry") or "Unknown").replace("|", "/")
            company = (item.get("Company") or "Unknown").replace("|", "/")
            img_path = (item.get("Image Path") or "").replace("|", "/")
            launch = (item.get("Launch String") or "").replace("|", "/")
            if len(launch) > 80:
                launch = launch[:77] + "..."
            res.append(f"| {entry_name} | {company} | `{img_path}` | `{launch}` |")
        if len(items) > 25:
            res.append(f"| ... | ... and {len(items) - 25} more omitted | ... | ... |")
        res.append("")

    return wrap_untrusted_data("\n".join(res), label="AUTORUNS ANALYSIS")


async def persistence_audit() -> str:
    """Forensic audit of autostart persistence: Registry Run, Startup Folders, Winlogon, IFEO hijacks, AppInit_DLLs, WMI subscriptions, Tasks, and Services."""
    ps = r"""
Write-Output "=== COMPREHENSIVE PERSISTENCE AUDIT ==="

# 1. Registry Run & RunOnce (HKLM, HKCU, and Wow6432Node)
Write-Output "`n--- 1. Registry Run & RunOnce Keys ---"
$keys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($k in $keys) {
    if (Test-Path $k) {
        $props = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                Write-Output "  [$k] $($_.Name) = $($_.Value)"
            }
        }
    }
}

# 2. Startup Folders
Write-Output "`n--- 2. Startup Folders ---"
$startup_paths = @(
    (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
    (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
)
$startup_found = 0
foreach ($p in $startup_paths) {
    if (Test-Path $p) {
        $files = Get-ChildItem -Path $p -File -ErrorAction SilentlyContinue
        if ($files) {
            foreach ($f in $files) {
                $startup_found++
                Write-Output "  [Startup File] $($f.FullName) ($($f.Length) bytes)"
            }
        }
    }
}
if ($startup_found -eq 0) { Write-Output "  No files found in User or System Startup folders." }

# 3. Winlogon Overrides
Write-Output "`n--- 3. Winlogon Overrides ---"
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if (Test-Path $winlogon) {
    $props = Get-ItemProperty -Path $winlogon -ErrorAction SilentlyContinue
    Write-Output "  Shell:     $($props.Shell)"
    Write-Output "  Userinit:  $($props.Userinit)"
    if ($props.Taskman) { Write-Output "  [ALERT] Taskman override: $($props.Taskman)" }
}

# 4. Image File Execution Options (IFEO) Debugger Hijacks
Write-Output "`n--- 4. IFEO Debugger Hijacks ---"
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
$hijacks = 0
if (Test-Path $ifeo) {
    Get-ChildItem -Path $ifeo -ErrorAction SilentlyContinue | ForEach-Object {
        $sub = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
        if ($sub.Debugger) {
            $hijacks++
            Write-Output "  [HIJACK DETECTED] $($_.PSChildName) -> Debugger: $($sub.Debugger)"
        }
    }
}
if ($hijacks -eq 0) { Write-Output "  No IFEO debugger hijacks detected." }

# 5. AppInit_DLLs
Write-Output "`n--- 5. AppInit_DLLs (DLL Injection) ---"
$appinit_key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
if (Test-Path $appinit_key) {
    $sub = Get-ItemProperty -Path $appinit_key -ErrorAction SilentlyContinue
    $app_dlls = $sub.AppInit_DLLs
    $load_app = $sub.LoadAppInit_DLLs
    if ($app_dlls) {
        Write-Output "  [ALERT] AppInit_DLLs Present: $app_dlls (LoadAppInit_DLLs: $load_app)"
    } else {
        Write-Output "  AppInit_DLLs is clean (empty)."
    }
}

# 6. WMI Event Consumers (Fileless Persistence)
Write-Output "`n--- 6. WMI Event Subscriptions ---"
$wmi_consumers = Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue
if ($wmi_consumers) {
    foreach ($w in $wmi_consumers) {
        Write-Output "  [WMI Consumer] $($w.Name): $($w.CommandLineTemplate)"
    }
} else {
    Write-Output "  No custom WMI event consumers detected."
}

# 7. Active Non-Microsoft Scheduled Tasks
Write-Output "`n--- 7. Non-Microsoft Scheduled Tasks ---"
$tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch '\\Microsoft\\' -and $_.State -ne 'Disabled' } | Select-Object -First 25
if ($tasks) {
    foreach ($t in $tasks) {
        $action = $t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }
        Write-Output "  Task: $($t.TaskName) | State: $($t.State) | Action: $action"
    }
} else {
    Write-Output "  No non-Microsoft scheduled tasks found."
}

# 8. Non-Standard Services
Write-Output "`n--- 8. Non-Standard Services ---"
$services = Get-CimInstance Win32_Service | Where-Object {
    $_.PathName -and $_.PathName -notmatch 'C:\\Windows\\system32' -and $_.PathName -notmatch 'C:\\Windows\\servicing'
} | Select-Object -First 25
if ($services) {
    foreach ($s in $services) {
        Write-Output "  Service: $($s.Name) [$($s.State)] -> $($s.PathName)"
    }
} else {
    Write-Output "  No non-standard services found."
}
"""
    stdout, _, _ = await run_powershell_async(ps, timeout=60)
    return wrap_untrusted_data(stdout, label="PERSISTENCE AUDIT")


async def generate_ioc_report(file_path: str, output_path: str = "") -> str:
    """Report static indicators and any unresolved script references in Markdown."""
    try:
        target = require_sample_file(file_path, allow_output_root=True)
        script = text_script_type(target)
        file_path = str(target)
    except Exception as e:
        return f"[-] Security Refusal: {e}"

    base_name = os.path.basename(file_path)
    try:
        if not output_path:
            stem = os.path.splitext(base_name)[0]
            output_path = str(get_run_temp_dir("ioc") / f"{stem}_ioc_report.md")
        destination = validate_output_path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
    except (PermissionError, ValueError) as exc:
        return f"[-] Security Refusal on output_path: {exc}"
    except (OSError, RuntimeError) as exc:
        return f"[-] Could not prepare IOC report directory ({type(exc).__name__})."

    checks = [
        ("Hashes", get_file_hash, {}),
        ("Signature", sigcheck_analyze, {}),
        ("PE", pe_info, {}),
        ("CAPA", capa_analyze, {}),
        ("Strings", strings_extract, {"min_length": 5, "strings_only": True}),
    ]
    if script == "script:vbs":
        checks.append(("VBScript", review_vbscript, {}))
        checks.append(("olevba", vbs_analyze, {}))
    inputs = {}
    timings = []
    async for name, output, elapsed_ms in _run_checks(file_path, checks):
        inputs[name] = output
        timings.append(f"{name}={elapsed_ms}ms")
    statuses = {name: result_status(text) for name, text in inputs.items()}
    overall = analysis_status(statuses.values())
    report = [
        "# Static indicator report",
        "",
        f"    Target file: {file_path}",
        f"    Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"    Report status: {overall}",
        "    Stage results: " + ", ".join(f"{name}={status}" for name, status in statuses.items()),
        "    Elapsed: " + ", ".join(timings),
        "",
        "Treat all strings as untrusted leads. Static matches cannot establish network contact or file creation.",
    ]

    def section(title: str, observations: list[str]) -> None:
        # Indent evidence so markup embedded in strings cannot create active links or images.
        report.extend(["", f"## {title}", ""])
        report.extend("    " + line for item in observations for line in item.splitlines())

    if "VBScript" in inputs:
        section("VBScript findings", [inputs["VBScript"]])
        if statuses["olevba"] == "ok":
            section("olevba findings", [inputs["olevba"]])
        else:
            section("olevba coverage", [inputs["olevba"]])
    if statuses["Strings"] == "ok":
        iocs = analyze_strings(inputs["Strings"], bounded=False)["iocs"]
        network_keys = ("urls", "domains", "ipv4")
        no_network = script and not any(iocs[key] for key in network_keys)
        if no_network:
            report.extend(["", "No literal URLs, domains or public IPv4 addresses matched in this script's extracted strings."])
        empty = []
        for key, title in (
            ("urls", "Candidate URLs"), ("domains", "Candidate domains"),
            ("ipv4", "Candidate public IPv4 addresses"), ("commands", "Command-related strings"),
            ("file_paths", "File paths"), ("registry_keys", "Registry keys"), ("pdb_paths", "PDB paths"),
        ):
            values = iocs[key]
            if values:
                section(f"{title} ({len(values)})", values)
            elif not no_network or key not in network_keys:
                empty.append(title.lower())
        if empty:
            report.extend(["", "No matches in the extracted strings for " + ", ".join(empty) + "."])
    else:
        section("Indicator coverage", ["Strings unavailable. Network and host indicators were not assessed.",
                                       inputs["Strings"]])

    if statuses["CAPA"] == "ok":
        ttps = extract_capa_ttps(inputs["CAPA"])
        section("Capability mappings (capa)", ttps or ["No technique identifiers parsed from capa output."])
    elif statuses["CAPA"] == "not_applicable":
        report.extend(["", "capa does not map capabilities for script source."])
    else:
        section("Capability coverage", ["Capability mappings were not assessed.", inputs["CAPA"]])
    for name in ("Hashes", "Signature", "PE"):
        if statuses[name] != "not_applicable":
            section(name, [inputs[name]])
    report_content = redact_credentials("\n".join(report))

    try:
        write_new_text(destination, report_content)
    except FileExistsError:
        return "[-] IOC report already exists. Choose a new output path or omit output_path."
    except (OSError, ValueError, RuntimeError) as exc:
        return f"[-] Could not save IOC report ({type(exc).__name__})."

    res = (
        f"=== IOC Report Generated ===\n"
        f"Saved to: {destination}\n\n"
        f"{report_content[:2500]}\n\n"
        f"[... Full report ({len(report_content)} characters) written to {output_path} ...]"
    )
    prefix = {
        "ok": "",
        "partial": "[!] Partial IOC report. Review the coverage gaps and stage results.\n",
        "failed": "[-] IOC analysis failed. Review input stage results.\n",
    }[overall]
    return prefix + wrap_untrusted_data(res, label="IOC REPORT")


async def unpack_and_triage(file_path: str) -> str:
    """End-to-end automated pipeline: detect packing/obfuscation, unpack payload, and run deep static triage on unpacked binary."""
    try:
        file_path = str(require_sample_file(file_path, allow_output_root=True))
    except Exception as e:
        return f"[-] Security Refusal: {e}"

    base_name = os.path.basename(file_path)
    res_lines = [
        "=" * 65,
        f"AUTOMATED UNPACK & TRIAGE PIPELINE: {base_name}",
        "=" * 65,
        f"Input File: {file_path}\n",
        "--- STAGE 1: Automated Packer Detection & Unpacking ---"
    ]

    unpack_meta = await unpack_detect_and_try_structured(file_path)
    res_lines.append(unpack_meta["report"])

    # Directly consume structured output with physical file verification
    unpacked_file = None
    if unpack_meta.get("success") and unpack_meta.get("unpacked_file"):
        cand = unpack_meta["unpacked_file"]
        if os.path.isfile(cand) and os.path.getsize(cand) > 0:
            unpacked_file = cand

    target_for_triage = unpacked_file or file_path
    is_unpacked = bool(unpacked_file)

    res_lines.append("\n" + "=" * 65)
    if is_unpacked:
        res_lines.append(f"--- STAGE 2: Deep Static Triage of Unpacked Binary ---")
        res_lines.append(f"Unpacked Target: {unpacked_file} (Engine: {unpack_meta.get('engine', 'auto')})")
    else:
        res_lines.append(f"--- STAGE 2: Deep Static Triage of Original Binary ---")
        res_lines.append(f"(Binary was not packed or already clean: {file_path})")
    res_lines.append("=" * 65 + "\n")

    triage_res = await triage_full(target_for_triage)
    res_lines.append(triage_res)
    triage_refused = triage_res.lstrip().startswith("[-]")

    if is_unpacked:
        orig_size = os.path.getsize(file_path)
        new_size = os.path.getsize(unpacked_file)
        res_lines.append("\n" + "=" * 65)
        res_lines.append("--- STAGE 3: Comparative Analysis Summary ---")
        res_lines.append(f"Original Binary:  {file_path} ({orig_size} bytes)")
        res_lines.append(f"Unpacked Payload: {unpacked_file} ({new_size} bytes)")
        diff_pct = round(((new_size - orig_size) / max(orig_size, 1)) * 100, 1)
        res_lines.append(f"Size Change:      {diff_pct}%")
        res_lines.append(f"Unpack Engine:    {unpack_meta.get('engine', 'auto')}")
        if triage_refused:
            res_lines.append("Stage 2 triage of the unpacked artifact was refused; see refusal details above.")
        elif result_status(triage_res) != "ok":
            res_lines.append("Stage 2 triage was incomplete. Review the stage statuses before drawing conclusions.")
        else:
            res_lines.append("Stage 2 completed. Verify the extracted artifact before further analysis.")
        res_lines.append("=" * 65)

    summary = safe_truncate("\n".join(res_lines), max_chars=45000)
    if result_status(triage_res) != "ok":
        return "[!] Partial triage\n" + summary
    return summary
