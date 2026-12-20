"""Automated composite playbooks for malware analysis and triage on Flare-VM."""

import asyncio
import csv
import io
import os
import re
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
from ..reporting import RunReport, result_status, write_new_text
from ..security import (
    collect_full_output,
    feature_enabled,
    require_sample_file,
    validate_dynamic_target,
    validate_output_path,
    wrap_untrusted_data,
    redact_credentials,
)

_DYNAMIC_LOCK = asyncio.Lock()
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
from .network import is_public_ioc_ip
from .injection import hollows_hunter_scan, unpack_detect_and_try_structured


async def triage_full(file_path: str) -> str:
    """Run full automated 8-stage static triage pipeline: Hashes, Signatures, PE structure, DIE, Entropy & RWX, CAPA, FLOSS, YARA."""
    try:
        file_path = str(require_sample_file(file_path, allow_output_root=True))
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
    with collect_full_output():
        for name, analyze, options in stages:
            try:
                output = await analyze(file_path, **options)
            except Exception as exc:
                output = f"[-] {name} failed: {exc}"
            report.add(name, output)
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


def _defang_text(text: str) -> str:
    """Safely defang URLs, domain names, and IPv4 addresses for threat intelligence reporting."""
    # Defang URLs: http -> hxxp
    text = re.sub(r"https?://", lambda m: m.group(0).replace("http", "hxxp"), text)
    # Defang IP addresses: 1.2.3.4 -> 1.2.3[.]4
    text = re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", r"\1.\2.\3[.]\4", text)
    # Defang common TLD domains: example.com -> example[.]com
    tlds = r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|me|online|site|cc|tk|to|pw|su|onion)"
    text = re.sub(rf"\b([a-zA-Z0-9-]+)\.({tlds})\b", r"\1[.]\2", text, flags=re.IGNORECASE)
    return text


async def generate_ioc_report(file_path: str, output_path: str = "") -> str:
    """Compile an automated, defanged Threat Intelligence & IOC Markdown report for a binary sample."""
    try:
        file_path = str(require_sample_file(file_path, allow_output_root=True))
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

    # Extract indicators before applying any MCP preview limits.
    with collect_full_output():
        hashes_str = await get_file_hash(file_path)
        sig_str = await sigcheck_analyze(file_path)
        pe_str = await pe_info(file_path)
        capa_str = await capa_analyze(file_path)
        strings_raw = await strings_extract(file_path, min_length=5)

    # 2. Extract Network Indicators from Strings
    raw_urls = set(re.findall(r"https?://[a-zA-Z0-9\-._~:/?#[\]@!$&'()*+,;=%]+", strings_raw, re.IGNORECASE))
    SCHEMA_DOMAINS = (
        "schemas.microsoft.com",
        "schemas.openxmlformats.org",
        "www.w3.org",
        "tempuri.org",
        "purl.org",
        "xml.org",
        "xmlsoap.org",
        "oasis-open.org",
    )
    filtered_urls = {
        u for u in raw_urls
        if not any(domain in u.lower() for domain in SCHEMA_DOMAINS)
    }
    raw_ips = set(re.findall(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b", strings_raw))
    # Filter non-routable, private, loopback, or multicast IPs
    filtered_ips = {ip for ip in raw_ips if is_public_ioc_ip(ip)}
    raw_pdbs = set(re.findall(r"[a-zA-Z]:\\[^\x00-\x1f<>\":|?*]+\.pdb", strings_raw, re.IGNORECASE))

    # Defang indicators
    defanged_urls = [_defang_text(u) for u in sorted(filtered_urls)]
    defanged_ips = [_defang_text(ip) for ip in sorted(filtered_ips)]

    # 3. Extract Candidate Command Lines & Scripting Invocations
    raw_cmd_lines = {}
    for line in strings_raw.splitlines():
        line_clean = line.strip()
        if len(line_clean) < 8 or len(line_clean) > 300:
            continue
        lower = line_clean.lower()
        if any(trigger in lower for trigger in ("cmd.exe", "powershell", "ping ", "del /", "reg add", "net user", "net localgroup", "wscript", "cscript", "bitsadmin", "certutil", "vssadmin", "schtasks", "sc.exe", "rundll32", "regsvr32", "mshta", "curl ", "wget ")):
            raw_cmd_lines[line_clean] = None

    # 4. Extract Staged / Dropped File Paths
    raw_file_paths = {}
    for line in strings_raw.splitlines():
        line_clean = line.strip()
        if len(line_clean) < 6 or len(line_clean) > 260 or line_clean.startswith("File:"):
            continue
        m = re.search(r"(?:[a-zA-Z]:\\|%[a-zA-Z_]+%\\)(?:Users|ProgramData|Windows|temp|Documents|Downloads|AppData|Local|Roaming)\\[^\x00-\x1f<>\":|?* ]+\.(?:exe|dll|dat|bin|bat|cmd|vbs|ps1|tmp|txt|ico|png|jpg|sys)", line_clean, re.IGNORECASE)
        if m:
            fp = m.group(0)
            if not fp.lower().endswith(".pdb"):
                raw_file_paths[fp] = None

    # 5. Extract MITRE ATT&CK TTPs and Capabilities from CAPA
    ttps = []
    for line in capa_str.splitlines():
        line_s = line.strip()
        if any(marker in line_s for marker in ("ATT&CK", "T1", "T0", "MBC", "objective", "behavior")):
            if not line_s.startswith("=") and not line_s.startswith("-") and len(line_s) > 4:
                ttps.append(line_s)

    # 6. Build Report
    inputs = {"Hashes": hashes_str, "Signature": sig_str, "PE": pe_str, "CAPA": capa_str, "Strings": strings_raw}
    statuses = {name: result_status(text) for name, text in inputs.items()}
    partial = any(status != "ok" for status in statuses.values())
    report = [
        f"# Threat Intelligence & IOC Report: {base_name}",
        f"\n**Target File**: `{file_path}`",
        "**Analysis Mode**: Static & Capability Extraction",
        "Stage results: " + ", ".join(f"{name}={status}" for name, status in statuses.items()),
        f"**Generated**: {time.strftime('%Y-%m-%d %H:%M:%S')}\n",
        "---",
        "## 1. File Identification & Hashes\n",
        hashes_str,
        "\n---",
        "## 2. Authenticode Signature & Verification\n",
        sig_str,
        "\n---",
        "## 3. PE Structure & Suspicious API Capability Profile\n",
        pe_str,
        "\n---",
        "## 4. Candidate Network Indicators (Unverified Strings - Defanged)\n",
    ]

    if defanged_urls:
        report.append("### Extracted Candidate URLs (Defanged)")
        for u in defanged_urls:
            report.append(f"- `{u}`")
        report.append("")
    else:
        report.append("- No public HTTP/HTTPS URLs extracted from strings.\n")

    if defanged_ips:
        report.append("### Extracted Candidate Public IPv4 Addresses (Defanged)")
        for ip in defanged_ips:
            report.append(f"- `{ip}`")
        report.append("")
    else:
        report.append("- No public IPv4 addresses extracted from strings.\n")

    if raw_pdbs:
        report.append("### PDB Debug Paths")
        for pdb in raw_pdbs:
            report.append(f"- `{pdb}`")
        report.append("")

    report.append("---")
    report.append("## 5. Candidate Command Lines & Shell Invocations\n")
    if raw_cmd_lines:
        for cmd in raw_cmd_lines:
            report.append(f"- `{cmd}`")
        report.append("")
    else:
        report.append("- No shell or scripting command lines identified in strings.\n")

    report.append("---")
    report.append("## 6. Candidate Staged & Dropped File Paths\n")
    if raw_file_paths:
        for fp in raw_file_paths:
            report.append(f"- `{fp}`")
        report.append("")
    else:
        report.append("- No filesystem paths identified in strings.\n")

    report.append("---")
    report.append("## 7. MITRE ATT&CK Tactics & Capabilities (CAPA)\n")
    if ttps:
        for t in ttps:
            report.append(f"- {t}")
    else:
        report.append("Refer to full CAPA report for complete MITRE ATT&CK mapping.")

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
    prefix = "[!] Partial IOC report. Review input stage results.\n" if partial else ""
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
