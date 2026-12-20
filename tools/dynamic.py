"""Dynamic analysis and process/registry monitoring tools for Flare-VM."""

import asyncio
import csv
import io
import os
import time
from pathlib import Path
from typing import Optional, Any, Dict
import psutil
from ..config import resolve_tool
from ..helpers import run_command_async, run_powershell_async, launch_gui_app, launch_gui_app_proc
from ..security import get_output_root, validate_output_path, wrap_untrusted_data, feature_enabled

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


def _analyze_procmon_csv(
    csv_path: str, pml_path: str, filter_process: str = "", ignore_noise: bool = True,
    *, tracked_pids: set[int] | None = None,
) -> str:
    """Read the complete export and keep only aggregate counts and a bounded name sample."""
    total = selected = malformed = noise = outside = name_filtered = 0
    file_ops = reg_ops = tcp_ops = udp_ops = proc_ops = 0
    names = set()
    network_rows = []
    more_names = False
    noise_names = {name.casefold() for name in KNOWN_SYSTEM_NOISE}
    wanted = filter_process.casefold()
    with open(csv_path, "rb") as bf:
        prefix = bf.read(2)
        bf.seek(0)
        encoding = "utf-16" if prefix in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        with io.TextIOWrapper(bf, encoding=encoding, errors="replace", newline="") as stream:
            reader = csv.reader(stream, strict=True)
            try:
                headers = [h.strip().casefold() for h in next(reader, [])]
                required = ["process name", "operation"]
                if tracked_pids is not None:
                    required.append("pid")
                if any(h not in headers for h in required):
                    return "[-] ProcMon CSV missing required columns: " + ", ".join(required)
                name_col, op_col = headers.index("process name"), headers.index("operation")
                pid_col = headers.index("pid") if tracked_pids is not None else None
                path_col = headers.index("path") if "path" in headers else None
                result_col = headers.index("result") if "result" in headers else None
                last_col = max(name_col, op_col, pid_col or 0)
                for row in reader:
                    if not row:
                        continue
                    total += 1
                    if len(row) <= last_col:
                        malformed += 1
                        continue
                    name = row[name_col].replace("\x00", "").strip()
                    operation = row[op_col].replace("\x00", "").strip()
                    if not name or not operation:
                        malformed += 1
                        continue
                    if pid_col is not None:
                        try:
                            pid = int(row[pid_col].strip())
                        except ValueError:
                            malformed += 1
                            continue
                        if pid not in tracked_pids:
                            outside += 1
                            continue
                    if wanted and wanted not in name.casefold():
                        name_filtered += 1
                        continue
                    # Explicit PID scope takes precedence over the host noise list.
                    if tracked_pids is None and ignore_noise and name.casefold() in noise_names:
                        noise += 1
                        continue
                    selected += 1
                    if len(names) < 30:
                        names.add(name)
                    elif name not in names:
                        more_names = True
                    if operation.startswith(("CreateFile", "WriteFile", "ReadFile", "DeleteFile", "SetDispositionInformationFile")):
                        file_ops += 1
                    elif operation.startswith("Reg"):
                        reg_ops += 1
                    elif operation.startswith(("TCP", "UDP")):
                        if operation.startswith("TCP"):
                            tcp_ops += 1
                        else:
                            udp_ops += 1
                        if pid_col is not None and path_col is not None and len(network_rows) < 25:
                            if path_col < len(row) and row[path_col].strip():
                                path = row[path_col].strip().replace(".", "[.]")
                                result = row[result_col] if result_col is not None and result_col < len(row) else "unknown"
                                network_rows.append(f"CSV line {reader.line_num}, PID {pid}: {operation} | {path} | {result}")
                    elif operation.startswith(("Process Create", "Thread Create", "Load Image")):
                        proc_ops += 1
            except csv.Error as exc:
                return f"[-] ProcMon CSV parse failed at line {reader.line_num}: {exc}. Review {csv_path}"

    lines = [
        "=== ProcMon Analysis Summary ===",
        f"PML Log:        {pml_path}",
        f"CSV Log:        {csv_path} ({os.path.getsize(csv_path)} bytes)",
        f"Raw Events:     {total}",
        f"Filtered Events:{selected} (Noise filtered: {noise})",
        f"Excluded: {outside} outside PID set, {name_filtered} by name, {malformed} malformed",
        "",
        "--- Event Breakdown ---",
        f"File Operations:     {file_ops}",
        f"Registry Operations: {reg_ops}",
        f"Network Operations:  {tcp_ops + udp_ops} (TCP {tcp_ops}, UDP {udp_ops}, no packet payloads)",
        f"Process Operations:  {proc_ops}",
        f"Other Operations:    {selected - file_ops - reg_ops - tcp_ops - udp_ops - proc_ops}",
        "",
        "--- Active Monitored Processes (up to 30) ---",
        *[f"  - {name}" for name in sorted(names)],
    ]
    if more_names:
        lines.append("  ... additional process names omitted, all events counted")
    if tracked_pids is not None:
        lines.insert(1, "Scope: observed process tree PIDs only. PID reuse and missed short-lived children can affect attribution.")
        if tcp_ops + udp_ops:
            lines.append(f"Network event examples with paths: {len(network_rows)} of {tcp_ops + udp_ops}. Review the CSV for all events.")
            if network_rows:
                lines.append(wrap_untrusted_data("\n".join(network_rows), label="PROCMON NETWORK EVENTS"))
    if malformed or not total or (tracked_pids is not None and not selected):
        lines.insert(0, "[!] Partial ProcMon evidence: missing, malformed or unmatched events. Review the CSV.")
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
    ignore_noise: bool = True,
    *, tracked_pids: set[int] | None = None,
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

    summary = await asyncio.to_thread(
        _analyze_procmon_csv, csv_path, pml_path, filter_process, ignore_noise,
        tracked_pids=tracked_pids,
    )
    if stop_msg:
        summary = f"{summary}\n{stop_msg}"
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


def _snapshot_files(base: Path, phase: str) -> dict[str, Path]:
    return {
        "HKCU": base / f"reg_hkcu_{phase}.reg",
        "HKLM Run": base / f"reg_hklm_{phase}.reg",
        "HKLM RunOnce": base / f"reg_hklm_runonce_{phase}.reg",
        "Scheduled tasks": base / f"tasks_{phase}.txt",
        "Services": base / f"services_{phase}.txt",
    }


def _snapshot_entries(path: Path) -> set[str]:
    """Compare registry values in key context, including multiline .reg values."""
    registry = path.suffix == ".reg"
    entries = set()
    key = ""
    continuation = ""
    with path.open(encoding="utf-16" if registry else "utf-8-sig") as stream:
        for line in stream:
            line = line.strip()
            if not line or line.startswith("Windows Registry Editor"):
                continue
            if not registry:
                entries.add(line)
            elif line.startswith("["):
                key = line
                entries.add(key)
            else:
                value = continuation + line
                if value.endswith("\\"):
                    continuation = value[:-1]
                    continue
                entries.add(f"{key} {value}")
                continuation = ""
    if continuation or (registry and not key):
        raise ValueError("Incomplete registry export")
    return entries


def _compare_snapshots(base: Path) -> str:
    lines = ["=== Registry & System Diff ===", "Host-wide changes. Attribution to the target is unconfirmed."]
    partial = False
    after = _snapshot_files(base, "after")
    for label, before_path in _snapshot_files(base, "before").items():
        try:
            before = _snapshot_entries(validate_output_path(before_path))
            current = _snapshot_entries(validate_output_path(after[label]))
        except (ValueError, OSError) as exc:
            lines.append(f"{label}: unavailable ({type(exc).__name__})")
            partial = True
            continue
        added, removed = current - before, before - current
        lines.append(f"{label}: {len(added)} added, {len(removed)} removed")
        lines.extend(f"[+ADDED] {row}" for row in sorted(added))
        lines.extend(f"[-REMOVED] {row}" for row in sorted(removed))
    prefix = "[!] Partial snapshot coverage\n" if partial else ""
    return prefix + wrap_untrusted_data("\n".join(lines), label="HOST SNAPSHOT DIFF")


async def regshot_snapshot(action: str = "compare", workspace_dir: Optional[str] = None) -> str:
    """Snapshot selected registry keys, task and service states, or compare saved snapshots."""
    base = validate_output_path(workspace_dir) if workspace_dir else get_output_root()
    base.mkdir(parents=True, exist_ok=True)
    if action == "compare":
        return await asyncio.to_thread(_compare_snapshots, base)
    if action not in ("before", "after"):
        return "Invalid action. Choose 'before', 'after', or 'compare'."

    paths = _snapshot_files(base, action)
    # Literal PowerShell paths keep spaces, quotes and dollar signs in filenames inert.
    def literal(key: str) -> str:
        path = validate_output_path(paths[key])
        return "'" + str(path).replace("'", "''") + "'"

    script = f"""
$ErrorActionPreference = 'Stop'
reg.exe export HKCU {literal('HKCU')} /y | Out-Null
if ($LASTEXITCODE -ne 0) {{ Write-Output 'HKCU export failed' }}
reg.exe export HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run {literal('HKLM Run')} /y | Out-Null
if ($LASTEXITCODE -ne 0) {{ Write-Output 'HKLM Run export failed' }}
reg.exe export HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce {literal('HKLM RunOnce')} /y | Out-Null
if ($LASTEXITCODE -ne 0) {{ Write-Output 'HKLM RunOnce export failed' }}
Get-ScheduledTask | Select-Object TaskPath,TaskName,State | ConvertTo-Csv -NoTypeInformation |
    Set-Content -LiteralPath {literal('Scheduled tasks')} -Encoding UTF8
Get-Service | Select-Object Name,Status | ConvertTo-Csv -NoTypeInformation |
    Set-Content -LiteralPath {literal('Services')} -Encoding UTF8
"""
    stdout, stderr, code = await run_powershell_async(script, timeout=90)
    missing = [name for name, path in paths.items() if not path.is_file() or not path.stat().st_size]
    if code or stdout.strip() or stderr.strip() or missing:
        return f"[!] Partial {action} snapshot. Check exports for {missing or list(paths)} (exit code {code})."
    return f"Saved {action} snapshot of HKCU, HKLM Run and RunOnce, scheduled tasks and services."


async def detect_dropped_files(
    since_seconds: int = 120,
    target_dirs: list[str] = None,
    *, include_all: bool = False,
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
    unreadable = 0

    def count_error(_exc):
        nonlocal unreadable
        unreadable += 1

    SKIP_DIR_NAMES = {
        "microsoft", "packages", "windowsapps", "chocolatey", "pip",
        "cache", "crashes", "inetcache", "history", "cookies"
    }

    for d in scan_dirs:
        base_depth = d.rstrip("\\/").count(os.sep)
        for root, dirs, files in os.walk(d, onerror=count_error):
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
                except OSError:
                    unreadable += 1
                    continue

    lines = [
        "=== Dropped & Modified Files Detection ===",
        "Host-wide time correlation only. These changes may come from unrelated processes.",
        f"Time Window: Past {since_seconds} seconds",
        f"Scanned Directories: {len(scan_dirs)}",
        f"Total New/Modified Files: {len(suspicious) + len(discovered)}",
        f"Suspicious Extensions:    {len(suspicious)}",
        ""
    ]

    if suspicious:
        lines.append("--- Recent files with flagged extensions ---")
        for item in (suspicious if include_all else suspicious[:40]):
            lines.append(f"[!] Path:   {item['path']}")
            lines.append(f"    Size:   {item['size']} bytes ({round(item['size']/1024, 2)} KB)")
            lines.append(f"    SHA256: {item['sha256']}")
            lines.append("")

    if not include_all and len(suspicious) > 40:
        lines.append(f"  ... and {len(suspicious) - 40} more files")

    if discovered:
        lines.append("--- Other Modified / Created Files ---")
        for item in (discovered if include_all else discovered[:30]):
            lines.append(f"  [-] {item['path']} ({item['size']} bytes)")
        if not include_all and len(discovered) > 30:
            lines.append(f"  ... and {len(discovered) - 30} more files")

    if not suspicious and not discovered:
        lines.append("No changes observed in the readable subset of monitored directories.")
    if unreadable:
        lines.insert(0, f"[!] Partial file coverage: {unreadable} entries could not be read.")

    return "\n".join(lines)

