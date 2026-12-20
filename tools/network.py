"""Host socket observations and passive TShark evidence."""

import asyncio
import ipaddress
from pathlib import Path

import psutil

from ..config import resolve_tool
from ..helpers import run_powershell_async, run_command_async
from ..security import require_feature, validate_output_path, wrap_untrusted_data


def is_public_ioc_ip(ip_str: str) -> bool:
    """Check if an IPv4/IPv6 string is a valid, publicly-routable global IP (not private, loopback, or multicast)."""
    try:
        obj = ipaddress.ip_address(ip_str.strip())
        return (
            obj.is_global
            and not obj.is_multicast
            and not obj.is_reserved
            and not obj.is_link_local
            and not obj.is_loopback
            and not obj.is_private
        )
    except ValueError:
        return False


def _address(addr) -> str:
    if not addr:
        return "*:*"
    host = f"[{addr.ip}]" if ":" in addr.ip else addr.ip
    return f"{host}:{addr.port}"


def _socket_snapshot() -> dict[tuple, str]:
    sockets = {}
    names = {0: "unknown", 4: "System"}
    for conn in psutil.net_connections(kind="inet"):
        pid = conn.pid or 0
        if pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except psutil.Error:
                names[pid] = "unknown"
        proto = {1: "TCP", 2: "UDP"}.get(conn.type, str(conn.type))
        key = (pid, proto, _address(conn.laddr), _address(conn.raddr), conn.status or "NONE")
        sockets[key] = names[pid]
    return sockets


def _socket_lines(sockets: dict[tuple, str]) -> list[str]:
    return [
        f"  [{proto}] {state:<12} {local} -> {remote} [PID: {pid} {name}]"
        for (pid, proto, local, remote, state), name in sorted(sockets.items())
    ]


async def _dns_snapshot() -> set[str]:
    stdout, _, code = await run_powershell_async(
        "$ErrorActionPreference = 'Stop'\n"
        'Get-DnsClientCache | ForEach-Object { "$($_.Entry) -> $($_.Data) (Type: $($_.Type))" }',
        timeout=15,
    )
    if code:
        raise RuntimeError("DNS cache query failed")
    return {line.strip() for line in stdout.splitlines() if line.strip()}


async def monitor_network(duration: int = 30) -> str:
    """Compare host socket states and DNS cache entries against initial snapshots."""
    duration = max(1, min(300, int(duration)))
    failures = []
    try:
        baseline = _socket_snapshot()
    except (OSError, psutil.Error) as exc:
        return f"[-] Socket baseline unavailable ({type(exc).__name__})."
    try:
        dns_before = await _dns_snapshot()
    except (OSError, RuntimeError):
        dns_before = None
        failures.append("DNS cache baseline unavailable.")

    observed = {}
    missed = 0
    for _ in range(duration):
        await asyncio.sleep(1)
        try:
            current = _socket_snapshot()
        except (OSError, psutil.Error):
            missed += 1
            continue
        observed.update({key: name for key, name in current.items() if key not in baseline})
    if missed:
        failures.append(f"Socket snapshots missed: {missed}/{duration}.")

    dns_added = None
    if dns_before is not None:
        try:
            dns_added = await _dns_snapshot() - dns_before
        except (OSError, RuntimeError):
            failures.append("Final DNS cache snapshot unavailable.")

    lines = [
        f"=== Host network changes ({duration}s requested) ===",
        "Socket polling can miss short connections. DNS cache changes are host-wide and have no PID attribution.",
        f"Baseline socket states: {len(baseline)}",
    ]
    if missed < duration:
        lines.append(f"New socket states observed: {len(observed)}")
        lines.extend(_socket_lines(observed))
    if dns_added is not None:
        lines.append(f"New DNS cache entries: {len(dns_added)}")
        lines.extend("  " + line.replace(".", "[.]") for line in sorted(dns_added))
    lines.extend(failures)
    if missed == duration and dns_added is None:
        prefix = "[-] Network observations unavailable.\n"
    elif failures:
        prefix = "[!] Partial network observation. Review collection gaps.\n"
    else:
        prefix = ""
    return prefix + wrap_untrusted_data("\n".join(lines), label="HOST NETWORK CHANGES")


async def network_connections_list(filter_pid: int = 0, state: str = "") -> str:
    """Show current host sockets with optional PID and state filters."""
    try:
        sockets = _socket_snapshot()
    except (OSError, psutil.Error) as exc:
        return f"[-] Socket snapshot unavailable ({type(exc).__name__})."
    selected = {
        key: name for key, name in sockets.items()
        if (not filter_pid or key[0] == filter_pid) and state.upper() in key[-1].upper()
    }
    lines = [
        "=== Active Network Sockets Snapshot ===",
        f"Matching socket states: {len(selected)} of {len(sockets)}",
        *_socket_lines(selected),
    ]
    return wrap_untrusted_data("\n".join(lines), label="HOST SOCKETS")


@require_feature("MAL_MCP_ENABLE_DYNAMIC")
async def wireshark_capture(duration: int = 20, output_pcap: str = r"C:\temp\mal_mcp\capture.pcap") -> str:
    """Record host packets to an unused path. Never report a stale file as a new capture."""
    duration = max(1, min(300, int(duration)))
    try:
        path = validate_output_path(output_pcap)
    except (OSError, ValueError, RuntimeError) as exc:
        return f"[-] Security Refusal: {exc}"
    try:
        tshark = resolve_tool("tshark")
    except FileNotFoundError:
        return "[-] Tool Unavailable: tshark.exe was not found on Flare-VM."

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Reserve the destination exclusively before TShark opens it.
        path.touch(exist_ok=False)
    except FileExistsError:
        return "[-] Capture destination already exists. Choose an unused output_pcap path."
    except OSError as exc:
        return f"[-] Could not reserve capture destination ({type(exc).__name__})."

    try:
        cmd = [tshark, "-n", "-a", f"duration:{duration}", "-w", str(path)]
        _, _, code = await run_command_async(cmd, timeout=duration + 15)
        size = path.stat().st_size
        if code or not size:
            reason = "[-] Timeout: TShark capture" if code == -1 else f"[-] TShark capture failed (exit code {code})"
            return f"{reason}. {size} bytes written. Any retained capture is incomplete."
        # Even a header-only capture has nonzero size.
        first, _, code = await run_command_async(
            [tshark, "-n", "-r", str(path), "-c", "1", "-T", "fields", "-e", "frame.number"], timeout=30,
        )
        if code or first.strip() != "1":
            reason = "verification failed" if code else "no packets recorded"
            return f"[!] Partial capture: {reason}. File retained at {path}"
    except OSError as exc:
        return f"[-] TShark capture failed ({type(exc).__name__})."
    finally:
        try:
            if path.stat().st_size == 0:
                path.unlink()
        except OSError:
            pass

    return (
        f"=== TShark Packet Capture Complete ===\nFile: {path}\nSize: {size} bytes\n"
        f"Requested duration: {duration}s\nHost-wide capture. Review with pcap_analyze."
    )


_MAX_FRAMES = 50000
_FIELDS = (
    "frame.number", "dns.flags.response", "dns.qry.name", "http.request.method",
    "http.host", "http.request.uri.path", "http.user_agent",
    "tls.handshake.extensions_server_name", "ip.dst", "ipv6.dst", "tcp.dstport", "udp.dstport",
)


def _display(value: str) -> str:
    return value.replace(".", "[.]").replace("://", "[:]//")


def _packet_report(path: Path, output: str) -> str:
    """Summarize one pass of TShark fields, retaining frame references and coverage gaps."""
    groups = {
        "DNS queries": {},
        "HTTP requests": {},
        "TLS server names": {},
        "Public destinations": {},
        "Other destinations (including lab addresses)": {},
    }
    frames = malformed = 0
    gaps = []
    for row in output.splitlines():
        if frames >= _MAX_FRAMES:
            gaps.append(f"Analysis stopped after {_MAX_FRAMES} frames.")
            break
        fields = row.split("\t")
        frames += 1
        if len(fields) != len(_FIELDS) or not fields[0].isdecimal():
            malformed += 1
            continue
        number, response, query, method, host, uri, agent, sni, ipv4, ipv6, tcp, udp = fields
        if response.lower() in {"0", "false"} and query:
            groups["DNS queries"].setdefault(query.lower().rstrip("."), number)
        if method:
            # Do not put query parameters or fragments into MCP previews or saved summaries.
            route = uri.partition("?")[0].partition("#")[0]
            request = f"{method} {host or '(no host)'} {route or '(no path)'}"
            if agent:
                request += f" | User-Agent: {agent}"
            groups["HTTP requests"].setdefault(request, number)
        if sni:
            groups["TLS server names"].setdefault(sni.lower().rstrip("."), number)
        address, port = ipv4 or ipv6, tcp or udp
        if address and port:
            group = "Public destinations" if is_public_ioc_ip(address) else "Other destinations (including lab addresses)"
            endpoint = f"[{address}]" if ":" in address else address
            groups[group].setdefault(f"{'TCP' if tcp else 'UDP'} {endpoint}:{port}", number)

    if malformed:
        gaps.append(f"Unreadable field rows: {malformed}.")
    if not frames:
        gaps.append("Capture contains no frames.")
    if frames and frames == malformed:
        return "[-] TShark returned no usable frame rows."
    lines = [
        "=== Offline packet evidence ===",
        f"File: {path.name} | Frames reviewed: {frames - malformed}",
        "Packet observations only. A destination alone cannot identify a process, connection success or C2.",
        "First field occurrence per frame. HTTP query strings omitted. Encrypted payloads are not inspected.",
        *gaps,
    ]
    for label, values in groups.items():
        lines.append(f"\n{label} ({len(values)} unique)")
        lines.extend(f"  [first frame {number}] {_display(value)}" for value, number in values.items())
    prefix = "[!] Partial packet analysis. Review coverage gaps.\n" if gaps else ""
    return prefix + wrap_untrusted_data("\n".join(lines), label="PCAP ANALYSIS REPORT")


async def pcap_analyze(pcap_path: str = r"C:\temp\mal_mcp\capture.pcap") -> str:
    """Read an existing capture under the output root with name resolution disabled."""
    try:
        path = validate_output_path(pcap_path)
        if not path.is_file():
            return "[-] PCAP file not found."
        if not path.stat().st_size:
            return "[-] PCAP file is empty (0 bytes)."
    except (OSError, ValueError, RuntimeError) as exc:
        return f"[-] Security Refusal: {exc}"
    try:
        tshark = resolve_tool("tshark")
    except FileNotFoundError:
        return "[-] Tool Unavailable: tshark.exe was not found on Flare-VM."

    # Read one additional frame so a truncated analysis is distinguishable from
    # a capture exactly at the limit. No interface or resolver is needed.
    cmd = [tshark, "-n", "-r", str(path), "-c", str(_MAX_FRAMES + 1), "-T", "fields", "-E", "occurrence=f"]
    for field in _FIELDS:
        cmd.extend(["-e", field])
    try:
        stdout, _, code = await run_command_async(cmd, timeout=60)
    except OSError as exc:
        return f"[-] TShark could not read the capture ({type(exc).__name__})."
    if code == -1:
        return "[-] Timeout: TShark exceeded 60 seconds. Packet coverage is unknown."
    if code:
        return f"[-] TShark read failed (exit code {code}). Check the capture format and TShark version."
    return _packet_report(path, stdout)
