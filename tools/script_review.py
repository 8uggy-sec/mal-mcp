"""Line-level VBScript observations for static reports. Never resolve script references."""

import re

from ..security import require_sample_file
from .indicators import defang_text


_MAX_BYTES = 1024 * 1024
_MAX_FINDINGS = 40
_ASSIGN = re.compile(r'(?i)^\s*Set\s+(\w+)\s*=\s*(.*)')
_SHELL = re.compile(r'(?i)^CreateObject\s*\(\s*"WScript\.Shell"\s*\)')
_RUN = re.compile(
    r'(?i)^\s*(?:Call\s+)?(\w+)\s*\.\s*Run\b\s*\(?\s*"((?:[^"]|"")*)"'
    r'\s*\)?\s*(?:,\s*(\d+)\b)?'
)
_POWERSHELL = re.compile(
    r'(?i)^\s*(?:"(?:[a-z]:\\[^"]*\\)?(?:powershell|pwsh)(?:\.exe)?"'
    r'|(?:[a-z]:\\[^\s"]*\\)?(?:powershell|pwsh)(?:\.exe)?)(?:\s|$)'
)
_SCRIPT_PATH = re.compile(r"""(?i)\b[A-Z]:\\[^\x00-\x1f"'<>|?*;]{1,512}?\.ps1(?![\w.])""")


def _review_lines(text: str, truncated: bool) -> str:
    shells = {}
    observations = []
    leads = []
    for number, line in enumerate(text.splitlines(), 1):
        if len(observations) + len(leads) >= _MAX_FINDINGS:
            truncated = True
            break
        if re.match(r"(?i)^\s*On\s+Error\s+Resume\s+Next\b", line):
            observations.append(f"Line {number} directs VBScript to continue after runtime errors.")
            continue
        assignment = _ASSIGN.match(line)
        if assignment:
            name = assignment[1].casefold()
            if _SHELL.match(assignment[2]):
                shells[name] = number
            else:
                shells.pop(name, None)
            continue

        call = _RUN.match(line)
        if not call:
            continue
        binding = shells.get(call[1].casefold())
        if not binding:
            continue
        command = call[2].replace('""', '"')
        if not _POWERSHELL.match(command):
            continue

        window = " with a hidden window" if call[3] == "0" else ""
        observations.append(
            f"Line {number} requests a PowerShell process{window} through WScript.Shell created on line {binding}."
        )
        if re.search(r"(?i)(?:^|\s)-ExecutionPolicy\s+Bypass\b", command):
            observations.append(f"Line {number} requests the Bypass execution policy for this process.")
        reads = re.search(r"(?i)\bReadAllText\b", command)
        evaluates = re.search(r"(?i)(?:^|[;\s])(?:IEX|Invoke-Expression)(?=\s|\()", command)
        for path in _SCRIPT_PATH.findall(command):
            if len(leads) >= _MAX_FINDINGS:
                truncated = True
                break
            leads.append(f"Line {number} references {defang_text(path)}")
        if reads and evaluates:
            observations.append(
                f"Line {number} contains ReadAllText and Invoke-Expression markers. "
                "Together they suggest an attempt to evaluate file contents as PowerShell code."
            )

    lines = []
    if leads:
        lines.extend([
            "This VBScript appears to launch PowerShell and reference a separate script.",
            *leads,
            "The report covers this file alone. The referenced scripts and their network behavior remain unverified.",
            "Review a separately collected copy of each referenced script as a new static input.",
        ])
    if truncated:
        lines.append("Source review reached its byte or finding limit.")
    lines.extend(observations)
    if not observations:
        lines.append("No supported VBScript launcher pattern matched in the reviewed text.")
    lines.append("These are source patterns. Execution, file creation and network contact are unverified.")
    prefix = "[!] Partial script coverage.\n" if leads or truncated else ""
    return prefix + "\n".join(lines)


async def review_vbscript(file_path: str) -> str:
    """Read only the validated input. Use original line numbers, independent of Strings output."""
    path = require_sample_file(file_path, allow_output_root=True)
    with path.open("rb") as stream:
        data = stream.read(_MAX_BYTES + 1)
    prefix = data[:_MAX_BYTES]
    encoding = "utf-16" if prefix.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = prefix.decode(encoding)
    except UnicodeDecodeError:
        text = prefix.decode("cp1252" if encoding == "utf-8-sig" else encoding, errors="replace")
    return _review_lines(text, len(data) > _MAX_BYTES)
