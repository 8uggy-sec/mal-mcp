"""Static oletools review of a validated VBScript file."""

import json
import sys
from pathlib import Path

from ..helpers import run_command_async
from ..security import require_sample_file, wrap_untrusted_data
from .formats import text_script_type
from .indicators import defang_text


async def vbs_analyze(file_path: str) -> str:
    """Use olevba for suspicious keywords and decoded strings without running the script."""
    try:
        path = require_sample_file(file_path, allow_output_root=True)
        if text_script_type(path) != "script:vbs":
            return "[i] Not applicable: expected a text VBScript (.vbs) file."
        if path.stat().st_size > 1024 * 1024:
            return "[-] VBScript exceeds the 1 MiB static analysis limit."
    except (OSError, PermissionError, ValueError) as exc:
        return f"[-] Security Refusal: {exc}"

    try:
        import oletools.olevba  # noqa: F401
    except ImportError:
        return "[-] Tool Unavailable: install the optional oletools dependency with mal-mcp[vbscript]."

    stdout, stderr, code = await run_command_async(
        [sys.executable, "-m", "oletools.olevba", "-a", "-j", str(path)], timeout=60,
    )
    if code == -1:
        return "[-] Timeout: olevba exceeded 60 seconds."
    if code:
        return f"[-] olevba failed (exit code {code}). {wrap_untrusted_data(stderr[:1000], label='OLEVBA ERROR')}"
    try:
        entries = json.loads(stdout)
        if not isinstance(entries, list):
            raise ValueError("expected a list")
        analyzed = [entry for entry in entries if isinstance(entry, dict) and entry.get("type") == "Text"]
        if not analyzed or any(entry.get("type") == "Error" for entry in entries):
            raise ValueError("olevba did not complete text analysis")
        findings = [item for entry in entries if isinstance(entry, dict)
                    for item in entry.get("analysis", []) if isinstance(item, dict)]
    except (ValueError, TypeError):
        return "[-] olevba returned invalid JSON."

    lines = ["=== VBScript static review (olevba) ===", f"Input: {path}",
             f"Findings: {len(findings)}", "Matches are leads for review, not proof of execution."]
    for item in findings[:100]:
        kind = str(item.get("type", "unknown"))[:32]
        value = defang_text(str(item.get("keyword", ""))[:500])
        description = defang_text(str(item.get("description", ""))[:500])
        lines.append(f"[{kind}] {value} | {description}")
    if len(findings) > 100:
        lines.append(f"{len(findings) - 100} additional findings omitted.")
    return wrap_untrusted_data("\n".join(lines), label="OLEVBA FINDINGS")
