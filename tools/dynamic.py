"""Dynamic analysis and process/registry monitoring tools for Flare-VM."""

import asyncio
import csv
import io
import os
import time
from pathlib import Path
from typing import Optional, Any, Dict
import psutil
from ..config import resolve_tool, TEMP_DIR
from ..helpers import run_command_async, run_powershell_async, launch_gui_app, launch_gui_app_proc, safe_truncate
from ..security import validate_output_path, wrap_untrusted_data, feature_enabled

_DEFAULT_PROCMON_PML = r"C:\temp\mal_mcp\procmon.pml"
_PROC_PROCESS_NAMES = {"procmon.exe", "procmon64.exe"}

_PROCMON_SESSION: Dict[str, Any] = {
    "pid": None,
    "pids": [],
    "pml": None,
    "procmon_path": None,
    "forced_termination": False,
    "last_stop_graceful": False,
    "last_export_ok": False,
}

KNOWN_SYSTEM_NOISE = {
    "SearchIndexer.exe", "SearchApp.exe", "TiWorker.exe", "TrustedInstaller.exe",
    "MpCmdRun.exe", "MsMpEng.exe", "taskhostw.exe", "System", "services.exe",
    "lsass.exe", "csrss.exe", "svchost.exe", "Registry"
}


def _list_procmon_processes() -> list[psutil.Process]:
    """Return currently running Process Monitor processes."""
    found: list[psutil.Process] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in _PROC_PROCESS_NAMES:
                found.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return found


def procmon_running() -> bool:
    """Return True while any Process Monitor process is still running."""
    return bool(_list_procmon_processes())


def procmon_clean_stop_verified() -> bool:
    """Return True only if ProcMon is stopped, exited gracefully, and exported CSV."""
    return (
        not procmon_running()
        and bool(_PROCMON_SESSION.get("last_stop_graceful"))
        and bool(_PROCMON_SESSION.get("last_export_ok"))
    )


async def _wait_for_procmon_exit(timeout: float) -> list[int]:
    """Wait up to timeout seconds for all ProcMon processes to exit; return remaining PIDs."""
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        remaining = [proc.pid for proc in _list_procmon_processes()]
        if not remaining or time.monotonic() >= deadline:
            return remaining
        await asyncio.sleep(0.25)


def _procmon_stop_timeout(pml_path: str) -> float:
    """Allow Process Monitor enough time to flush a large backing PML during /Terminate."""
    try:
        size_mb = os.path.getsize(pml_path) / (1024 * 1024)
    except OSError:
        size_mb = 0.0
    return min(120.0, max(15.0, 15.0 + size_mb / 10.0))


async def _terminate_procmon_instances(procmon_path: str, wait_timeout: float = 30.0) -> tuple[bool, bool, str]:
    """Gracefully stop all ProcMon instances via /Terminate and wait for clean driver unload.

    Returns (all_stopped, forced_fallback_used, status_message).
    """
    if not _list_procmon_processes():
        return True, False, ""

    term_error = ""
    try:
        _, stderr, code = await run_command_async([procmon_path, "/Terminate"], timeout=15)
        if code == -1 or "timed out" in (stderr or "").lower():
            term_error = stderr.strip() or "/Terminate command timed out"
    except Exception as e:
        term_error = str(e)

    remaining = await _wait_for_procmon_exit(wait_timeout)
    if not remaining:
        return True, False, ""

    # Only use a forceful fallback after the graceful flush window has expired.
    forced_pids: list[int] = []
    for pid in remaining:
        try:
            psutil.Process(pid).kill()
            forced_pids.append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    still_running = await _wait_for_procmon_exit(5.0)
    if still_running:
        detail = f" {term_error}" if term_error else ""
        return False, bool(forced_pids), (
            f"[-] Failed to stop ProcMon cleanly; remaining PID(s): {still_running}.{detail} "
            "ProcMon may be elevated under a different security context."
        )

    return True, bool(forced_pids), (
        f"[!] ProcMon did not exit within {wait_timeout:.0f}s after /Terminate; "
        f"force-terminated PID(s) {forced_pids}. Kernel driver cleanup may be incomplete."
    )


async def _export_procmon_csv(procmon_path: str, pml_path: str, csv_path: str) -> tuple[bool, str]:
    """Export a backing PML to CSV synchronously, waiting for ProcMon to finish writing."""
    if not os.path.isfile(pml_path) or os.path.getsize(pml_path) == 0:
        return False, f"PML file is missing or empty: {pml_path}"
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    if os.path.isfile(csv_path):
        try:
            os.remove(csv_path)
        except OSError as e:
            return False, f"Could not remove stale CSV {csv_path}: {e}"

    size_mb = os.path.getsize(pml_path) / (1024 * 1024)
    timeout = int(min(600, max(60, 45 + size_mb / 2)))
    cmd = [procmon_path, "/OpenLog", pml_path, "/SaveAs", csv_path, "/AcceptEula"]
    try:
        stdout, stderr, code = await run_command_async(cmd, timeout=timeout)
    except Exception as e:
        return False, f"CSV export failed: {e}"

    if code == -1 or "timed out" in (stderr or "").lower():
        try:
            if os.path.isfile(csv_path):
                os.remove(csv_path)
        except OSError:
            pass
        return False, f"CSV export timed out after {timeout}s; partial CSV removed."

    if os.path.isfile(csv_path) and os.path.getsize(csv_path) > 0:
        return True, f"{csv_path} ({os.path.getsize(csv_path)} bytes)"
    detail = (stderr or stdout or "").strip()
    return False, f"CSV export failed for {pml_path}: {detail or 'Process Monitor produced no CSV'}"


def _analyze_procmon_csv(csv_path: str, pml_path: str, filter_process: str = "", ignore_noise: bool = True) -> str:
    """Stream-analyze a ProcMon CSV export without loading the whole file into memory."""
    total_events = 0
    filtered_events = 0
    file_ops = 0
    reg_ops = 0
    net_ops = 0
    proc_ops = 0
    unique_procs = set()
    noise_count = 0

    with open(csv_path, "rb") as bf:
        prefix = bf.read(4)
        bf.seek(0)
        if prefix.startswith(b"\xff\xfe") or prefix.startswith(b"\xfe\xff"):
            text_stream = io.TextIOWrapper(bf, encoding="utf-16", errors="replace", newline="")
        elif prefix.startswith(b"\xef\xbb\xbf"):
            text_stream = io.TextIOWrapper(bf, encoding="utf-8-sig", errors="replace", newline="")
        else:
            text_stream = io.TextIOWrapper(bf, encoding="utf-8", errors="replace", newline="")

        with text_stream:
            reader = csv.reader(text_stream)
            next(reader, None)  # header
            for row in reader:
                if not row:
                    continue
                total_events += 1
                if len(row) >= 4:
                    proc_name = row[1].replace("\x00", "").strip('" ')
                    operation = row[3].replace("\x00", "").strip('" "')

                    if filter_process and filter_process.lower() not in proc_name.lower():
                        if total_events >= 100000:
                            break
                        continue

                    if ignore_noise and proc_name in KNOWN_SYSTEM_NOISE:
                        noise_count += 1
                        if total_events >= 100000:
                            break
                        continue

                    filtered_events += 1
                    unique_procs.add(proc_name)

                    if any(k in operation for k in ["CreateFile", "WriteFile", "ReadFile", "DeleteFile", "SetDispositionInformationFile"]):
                        file_ops += 1
                    elif "Reg" in operation:
                        reg_ops += 1
                    elif any(k in operation for k in ["TCP", "UDP"]):
                        net_ops += 1
                    elif any(k in operation for k in ["Process Create", "Thread Create", "Load Image"]):
                        proc_ops += 1

                if total_events >= 100000:
                    break

    lines = [
        "=== ProcMon Analysis Summary ===",
        f"PML Log:        {pml_path}",
        f"CSV Log:        {csv_path} ({os.path.getsize(csv_path)} bytes)",
        f"Raw Events:     {total_events}",
        f"Filtered Events:{filtered_events} (Noise filtered: {noise_count})",
        "",
        "--- Event Breakdown ---",
        f"File Operations:     {file_ops}",
        f"Registry Operations: {reg_ops}",
        f"Network Operations:  {net_ops}",
        f"Process Operations:  {proc_ops}",
        "",
        f"--- Active Monitored Processes ({len(unique_procs)}) ---",
    ]
    for p in sorted(unique_procs)[:30]:
        lines.append(f"  - {p}")
    if len(unique_procs) > 30:
        lines.append(f"  ... and {len(unique_procs) - 30} more")

    return "\n".join(lines)


async def procmon_start(output_path: str = _DEFAULT_PROCMON_PML) -> str:
    """Start Sysinternals Process Monitor capture in background with a backing PML file."""
    if not feature_enabled("MAL_MCP_ENABLE_DYNAMIC"):
        return (
            "Error: Refused. Feature 'MAL_MCP_ENABLE_DYNAMIC' is disabled by default for security.\n"
            "To enable this capability in your Flare-VM sandbox, set environment variable MAL_MCP_ENABLE_DYNAMIC=1."
        )
    try:
        output_path = str(validate_output_path(output_path))
    except Exception as e:
        return f"[-] Security Refusal: {e}"

    try:
        procmon_path = resolve_tool("procmon")
    except FileNotFoundError:
        return "[-] Tool Unavailable: Sysinternals procmon.exe was not found on Flare-VM."
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    # Ensure any prior capture exits cleanly before starting a new one.
    stopped, forced, stop_msg = await _terminate_procmon_instances(procmon_path, wait_timeout=30.0)
    if not stopped:
        return f"[-] Unable to start ProcMon: an existing Process Monitor instance could not be stopped.\n{stop_msg}"
    _PROCMON_SESSION.update({
        "pid": None,
        "pids": [],
        "pml": None,
        "procmon_path": None,
        "forced_termination": False,
        "last_stop_graceful": False,
        "last_export_ok": False,
    })

    # A stale PML must never be mistaken for a fresh capture.
    if os.path.exists(output_path):
        try:
            os.remove(output_path)
        except OSError as e:
            return f"[-] Unable to start ProcMon: cannot remove existing backing file {output_path}: {e}"
    if os.path.exists(output_path):
        return f"[-] Unable to start ProcMon: backing file still exists at {output_path}."

    args = ["/BackingFile", output_path, "/Quiet", "/Minimized", "/AcceptEula"]
    res, launch_pid = await launch_gui_app_proc(procmon_path, args)
    if not launch_pid:
        return f"[-] Failed to launch ProcMon: {res}"

    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        await asyncio.sleep(0.5)
        procs = _list_procmon_processes()
        if procs and os.path.isfile(output_path) and os.path.getsize(output_path) > 0:
            pids = [p.pid for p in procs]
            size = os.path.getsize(output_path)
            _PROCMON_SESSION.update({
                "pid": pids[-1],
                "pids": pids,
                "pml": output_path,
                "procmon_path": procmon_path,
                "forced_termination": False,
            })
            return (
                f"=== ProcMon Started ===\n"
                f"Executable:   {procmon_path}\n"
                f"Backing PML:  {output_path} ({size} bytes allocated)\n"
                f"Status:       Capturing all system events in background.\n"
                f"Next:         Execute target, then call 'procmon_stop' to export summary."
            )

    cleanup_note = ""
    if _list_procmon_processes():
        stopped_cleanup, forced_cleanup, cleanup_msg = await _terminate_procmon_instances(procmon_path, wait_timeout=10.0)
        if not stopped_cleanup or forced_cleanup:
            cleanup_note = f"\nCleanup: {cleanup_msg}"

    return (
        f"[-] ProcMon did not become ready within 15s (launch status: {res}).\n"
        f"    Backing PML was not allocated at {output_path}.\n"
        f"[!] Note: Sysinternals ProcMon requires Administrator elevation to load PROCMON24.SYS driver.\n"
        f"    If running in non-elevated context, launch your terminal/IDE as Administrator or accept UAC prompt."
        f"{cleanup_note}"
    )


async def procmon_stop(
    pml_path: str = _DEFAULT_PROCMON_PML,
    csv_path: str = r"C:\temp\mal_mcp\procmon.csv",
    filter_process: str = "",
    ignore_noise: bool = True
) -> str:
    """Stop Process Monitor cleanly, export captured PML to CSV, and analyze event operations with optional noise filtering."""
    if not feature_enabled("MAL_MCP_ENABLE_DYNAMIC"):
        return (
            "Error: Refused. Feature 'MAL_MCP_ENABLE_DYNAMIC' is disabled by default for security.\n"
            "To enable this capability in your Flare-VM sandbox, set environment variable MAL_MCP_ENABLE_DYNAMIC=1."
        )

    # Follow a custom path used by procmon_start when the caller leaves pml_path at its default.
    session_pml = _PROCMON_SESSION.get("pml")
    if pml_path == _DEFAULT_PROCMON_PML and session_pml and session_pml != _DEFAULT_PROCMON_PML:
        pml_path = session_pml

    try:
        pml_path = str(validate_output_path(pml_path))
        csv_path = str(validate_output_path(csv_path))
    except Exception as e:
        return f"[-] Security Refusal: {e}"

    try:
        procmon_path = resolve_tool("procmon")
    except FileNotFoundError:
        return "[-] Tool Unavailable: Sysinternals procmon.exe was not found on Flare-VM."
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)

    # /Terminate flushes outstanding events and unloads the minifilter driver cleanly;
    # wait for the process to exit before converting so the PML is complete and no driver residue remains.
    stopped, forced, stop_msg = await _terminate_procmon_instances(
        procmon_path,
        wait_timeout=_procmon_stop_timeout(pml_path),
    )
    effective_forced = bool(forced or _PROCMON_SESSION.get("forced_termination"))
    _PROCMON_SESSION.update({
        "pid": None,
        "pids": [],
        "forced_termination": effective_forced,
        "last_stop_graceful": bool(stopped and not effective_forced),
        "last_export_ok": False,
    })
    if not stopped:
        return f"[-] {stop_msg}"

    if not os.path.isfile(pml_path) or os.path.getsize(pml_path) == 0:
        pml_sz = os.path.getsize(pml_path) if os.path.isfile(pml_path) else 0
        note = f"\n{stop_msg}" if stop_msg else ""
        return (
            f"[-] ProcMon capture file not found or empty ({pml_path}, size={pml_sz} bytes).\n"
            f"[!] Note: Sysinternals ProcMon requires Administrator elevation to load PROCMON24.SYS driver.\n"
            f"    If running in non-elevated context, launch your terminal/IDE as Administrator.{note}"
        )

    exported, export_msg = await _export_procmon_csv(procmon_path, pml_path, csv_path)
    if not exported:
        return f"[-] ProcMon stopped, but {export_msg}"
    _PROCMON_SESSION["last_export_ok"] = True

    summary = _analyze_procmon_csv(csv_path, pml_path, filter_process=filter_process, ignore_noise=ignore_noise)
    if stop_msg:
        summary = f"{stop_msg}\n{summary}"
    return summary


async def procmon_export_csv(pml_path: str, csv_path: str) -> str:
    """Export an existing PML log file to CSV format safely without shell execution."""
    if not feature_enabled("MAL_MCP_ENABLE_DYNAMIC"):
        return (
            "Error: Refused. Feature 'MAL_MCP_ENABLE_DYNAMIC' is disabled by default for security.\n"
            "To enable this capability in your Flare-VM sandbox, set environment variable MAL_MCP_ENABLE_DYNAMIC=1."
        )
    try:
        pml_p = validate_output_path(pml_path)
        csv_p = validate_output_path(csv_path)
    except Exception as e:
        return f"[-] Security Refusal: {e}"

    if not pml_p.is_file():
        return f"[-] Error: PML file does not exist: {pml_p}"

    try:
        procmon_path = resolve_tool("procmon")
    except FileNotFoundError:
        return "[-] Tool Unavailable: Sysinternals procmon.exe was not found on Flare-VM."

    ok, msg = await _export_procmon_csv(str(procmon_path), str(pml_p), str(csv_p))
    if ok:
        return f"Successfully exported CSV: {msg}"
    return f"[-] Failed to export CSV: {msg}"


async def process_info(pid: int) -> str:
    """Inspect detailed information about a process: parent, modules, threads, handles, sockets."""
    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return f"Process with PID {pid} not found."
    except psutil.AccessDenied:
        return f"Access denied for process PID {pid}."

    try:
        mem = proc.memory_info()
        threads = proc.threads()
        connections = proc.net_connections()
        parent = proc.parent()
        cmdline = " ".join(proc.cmdline())
        exe = proc.exe()
    except Exception as e:
        return f"Error retrieving info for PID {pid}: {e}"

    lines = [
        f"=== Process Details: {proc.name()} (PID: {pid}) ===",
        f"Path:          {exe}",
        f"Command Line:  {cmdline}",
        f"Parent PID:    {parent.pid if parent else 'None'} ({parent.name() if parent else ''})",
        f"Memory RSS:    {mem.rss // (1024*1024)} MB",
        f"Thread Count:  {len(threads)}",
        f"Open Sockets:  {len(connections)}",
        "",
        "--- Network Connections ---"
    ]
    for c in connections:
        laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "*:*"
        lines.append(f"  {c.status:<12} {laddr} -> {raddr}")

    return "\n".join(lines)


async def regshot_snapshot(action: str = "compare", workspace_dir: Optional[str] = None) -> str:
    """Take a registry baseline ('before'), post-execution snapshot ('after'), or perform a differential comparison ('compare')."""
    base_dir = validate_output_path(workspace_dir) if workspace_dir else TEMP_DIR
    base_dir.mkdir(parents=True, exist_ok=True)
    before_hkcu = base_dir / "reg_hkcu_before.reg"
    before_hklm = base_dir / "reg_hklm_before.reg"
    after_hkcu = base_dir / "reg_hkcu_after.reg"
    after_hklm = base_dir / "reg_hklm_after.reg"
    tasks_before = base_dir / "tasks_before.txt"
    tasks_after = base_dir / "tasks_after.txt"
    services_before = base_dir / "services_before.txt"
    services_after = base_dir / "services_after.txt"

    if action == "before":
        ps = f"""
reg export HKCU "{before_hkcu}" /y | Out-Null
reg export HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run "{before_hklm}" /y | Out-Null
Get-ScheduledTask | Select-Object TaskName, State | Out-File "{tasks_before}" -Encoding UTF8
Get-Service | Select-Object Name, Status | Out-File "{services_before}" -Encoding UTF8
Write-Output "Registry and autostart baseline snapshot created."
"""
        stdout, _, _ = await run_powershell_async(ps, timeout=90)
        return stdout

    elif action == "after":
        ps = f"""
reg export HKCU "{after_hkcu}" /y | Out-Null
reg export HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run "{after_hklm}" /y | Out-Null
Get-ScheduledTask | Select-Object TaskName, State | Out-File "{tasks_after}" -Encoding UTF8
Get-Service | Select-Object Name, Status | Out-File "{services_after}" -Encoding UTF8
Write-Output "Post-execution snapshot created."
"""
        stdout, _, _ = await run_powershell_async(ps, timeout=90)
        return stdout

    elif action == "compare":
        ps = f"""
Write-Output "=== Registry & System Diff ==="

# 1. Compare HKCU
if ((Test-Path "{before_hkcu}") -and (Test-Path "{after_hkcu}")) {{
    $before = Get-Content "{before_hkcu}" -Encoding Unicode -ErrorAction SilentlyContinue
    $after = Get-Content "{after_hkcu}" -Encoding Unicode -ErrorAction SilentlyContinue
    $diff = Compare-Object $before $after -ErrorAction SilentlyContinue | Select-Object -First 100
    if ($diff) {{
        Write-Output "--- HKCU Changes ($($diff.Count)) ---"
        $diff | ForEach-Object {{
            $ind = if ($_.SideIndicator -eq '=>') {{ '[+ADDED]' }} else {{ '[-REMOVED]' }}
            if ($_.InputObject -match '^\\[|^"') {{
                Write-Output "  $ind $($_.InputObject)"
            }}
        }}
    }} else {{
        Write-Output "No HKCU changes detected."
    }}
}}

# 2. Compare HKLM Run
if ((Test-Path "{before_hklm}") -and (Test-Path "{after_hklm}")) {{
    $bm = Get-Content "{before_hklm}" -Encoding Unicode -ErrorAction SilentlyContinue
    $am = Get-Content "{after_hklm}" -Encoding Unicode -ErrorAction SilentlyContinue
    $diff_m = Compare-Object $bm $am -ErrorAction SilentlyContinue | Select-Object -First 50
    if ($diff_m) {{
        Write-Output "`n--- HKLM Run Key Changes ($($diff_m.Count)) ---"
        $diff_m | ForEach-Object {{
            $ind = if ($_.SideIndicator -eq '=>') {{ '[+ADDED]' }} else {{ '[-REMOVED]' }}
            if ($_.InputObject -match '^\\[|^"') {{
                Write-Output "  $ind $($_.InputObject)"
            }}
        }}
    }} else {{
        Write-Output "`nNo HKLM Run changes detected."
    }}
}}

# 3. Compare Scheduled Tasks
if ((Test-Path "{tasks_before}") -and (Test-Path "{tasks_after}")) {{
    $tb = Get-Content "{tasks_before}"
    $ta = Get-Content "{tasks_after}"
    $tdiff = Compare-Object $tb $ta -ErrorAction SilentlyContinue
    if ($tdiff) {{
        Write-Output "`n--- Scheduled Task Changes ---"
        $tdiff | ForEach-Object {{ Write-Output "  $($_.SideIndicator) $($_.InputObject)" }}
    }}
}}

# 4. Compare Services
if ((Test-Path "{services_before}") -and (Test-Path "{services_after}")) {{
    $sb = Get-Content "{services_before}"
    $sa = Get-Content "{services_after}"
    $sdiff = Compare-Object $sb $sa -ErrorAction SilentlyContinue
    if ($sdiff) {{
        Write-Output "`n--- Service Status Changes ---"
        $sdiff | ForEach-Object {{ Write-Output "  $($_.SideIndicator) $($_.InputObject)" }}
    }}
}}
"""
        stdout, _, _ = await run_powershell_async(ps, timeout=90)
        return stdout

    else:
        return "Invalid action. Choose 'before', 'after', or 'compare'."


async def detect_dropped_files(
    since_seconds: int = 120,
    target_dirs: list[str] = None
) -> str:
    """Scan common drop directories (%TEMP%, %APPDATA%, %LOCALAPPDATA%, Public, ProgramData) for newly created or modified files."""
    import hashlib
    import time
    from pathlib import Path

    cutoff = time.time() - since_seconds
    default_dirs = [
        os.environ.get("TEMP"),
        os.environ.get("APPDATA"),
        os.environ.get("LOCALAPPDATA"),
        r"C:\Users\Public",
        r"C:\ProgramData"
    ]
    scan_dirs = target_dirs or [d for d in default_dirs if d and os.path.isdir(d)]

    SUSPICIOUS_EXTENSIONS = {
        ".exe", ".dll", ".sys", ".scr", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".bat", ".cmd", ".ps1", ".hta", ".lnk", ".iso",
        ".vhd", ".zip", ".rar", ".7z", ".bin", ".dat"
    }

    discovered = []
    suspicious = []

    SKIP_DIR_NAMES = {
        "microsoft", "packages", "windowsapps", "chocolatey", "pip",
        "cache", "crashes", "inetcache", "history", "cookies"
    }

    for d in scan_dirs:
        base_depth = d.rstrip("\\/").count(os.sep)
        for root, dirs, files in os.walk(d):
            # Enforce max depth of 3 subdirectories
            current_depth = root.count(os.sep) - base_depth
            if current_depth >= 3:
                dirs.clear()
                continue

            # Prune noisy system cache directories
            dirs[:] = [subdir for subdir in dirs if subdir.lower() not in SKIP_DIR_NAMES]

            for f in files:
                full_path = os.path.join(root, f)
                try:
                    stat = os.stat(full_path)
                    mtime = max(stat.st_mtime, stat.st_ctime)
                    if mtime >= cutoff:
                        ext = Path(full_path).suffix.lower()
                        size = stat.st_size

                        # Calculate SHA256 if file is small enough (< 50MB)
                        sha256_hash = ""
                        if size < 50 * 1024 * 1024:
                            h = hashlib.sha256()
                            with open(full_path, "rb") as fh:
                                while chunk := fh.read(65536):
                                    h.update(chunk)
                            sha256_hash = h.hexdigest()

                        entry = {
                            "path": full_path,
                            "size": size,
                            "ext": ext,
                            "sha256": sha256_hash,
                            "mtime": mtime
                        }

                        if ext in SUSPICIOUS_EXTENSIONS:
                            suspicious.append(entry)
                        else:
                            discovered.append(entry)
                except (OSError, PermissionError):
                    continue

    lines = [
        "=== Dropped & Modified Files Detection ===",
        f"Time Window: Past {since_seconds} seconds",
        f"Scanned Directories: {len(scan_dirs)}",
        f"Total New/Modified Files: {len(suspicious) + len(discovered)}",
        f"Suspicious Extensions:    {len(suspicious)}",
        ""
    ]

    if suspicious:
        lines.append("--- Suspicious Dropped Executables / Scripts ---")
        for item in suspicious[:40]:
            lines.append(f"[!] Path:   {item['path']}")
            lines.append(f"    Size:   {item['size']} bytes ({round(item['size']/1024, 2)} KB)")
            lines.append(f"    SHA256: {item['sha256']}")
            lines.append("")

    if discovered:
        lines.append("--- Other Modified / Created Files ---")
        for item in discovered[:30]:
            lines.append(f"  [-] {item['path']} ({item['size']} bytes)")
        if len(discovered) > 30:
            lines.append(f"  ... and {len(discovered) - 30} more files")

    if not suspicious and not discovered:
        lines.append("No newly created or dropped files found in monitored directories.")

    return "\n".join(lines)

