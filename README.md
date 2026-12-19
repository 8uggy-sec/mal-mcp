# mal-mcp

[![CI](https://github.com/8uggy-sec/mal-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/8uggy-sec/mal-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB)](pyproject.toml)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4)](https://github.com/mandiant/flare-vm)
[![Model Context Protocol](https://img.shields.io/badge/MCP-stdio-555555)](https://modelcontextprotocol.io/)

Connect a Model Context Protocol (MCP) client to 53 static and behavioral analysis tools in a Windows FLARE-VM. Ask for a file hash, inspect a PE, run eight static checks in one call, or recursively triage extracted stages with defanged IOC rollups. The server saves JSON and plain-text reports locally and shows which checks completed.

[Quickstart](#quickstart) · [Client setup](docs/configuration.md) · [Usage](docs/usage.md) · [53 tools](docs/tools.md) · [Troubleshooting](docs/troubleshooting.md)

## What can you learn from Notepad?

> Run `triage_full` on `C:\Samples\notepad-demo.exe` without launching it. Explain the clipboard findings and tell me what the evidence actually proves.

![Static triage of a signed Notepad copy. Eight checks completed. capa identified clipboard capability and FLOSS found the OpenClipboard string.](docs/screenshots/notepad-triage.png)

In this run, capa identified a clipboard capability and FLOSS found `OpenClipboard`. A text editor has good reason to support paste. Neither finding shows that Notepad read the clipboard during the analysis. The file was never launched.

Read the same run as [plain text](examples/static-analysis-report.txt) or [JSON](examples/static-analysis-report.json). Both examples contain selected output with the local path normalized.

## Quickstart

Use a Windows FLARE-VM with Git, Python 3.10+ and [uv](https://docs.astral.sh/uv/getting-started/installation/). Prefer a local checkout? Follow [Install from source](docs/installation.md#install-from-source). For [Claude Desktop](docs/configuration.md#claude-desktop-and-cursor), [Cursor](docs/configuration.md#claude-desktop-and-cursor), [Claude Code](docs/configuration.md#claude-code) or [OpenCode](docs/configuration.md#opencode), use the matching configuration and continue at step 2.

### 1. Connect Codex

Add this entry to `%USERPROFILE%\.codex\config.toml`. Replace any existing `mal-mcp` entry. The first connection downloads the [pinned source revision](https://github.com/8uggy-sec/mal-mcp/commit/8a6ee394e8ff3af1abe5746a61cff455506f279a). This example limits Codex to seven tools for the walkthrough.

```toml
[mcp_servers.mal-mcp]
command = "uvx"
args = ["--from", "git+https://github.com/8uggy-sec/mal-mcp.git@8a6ee394e8ff3af1abe5746a61cff455506f279a", "mal-mcp"]
startup_timeout_sec = 120
tool_timeout_sec = 600
enabled_tools = ["check_flarevm_status", "get_file_hash", "pe_info", "sigcheck_analyze", "yara_scan", "triage_full", "generate_ioc_report"]

[mcp_servers.mal-mcp.env]
MAL_MCP_ENABLE_DYNAMIC = "0"
MAL_MCP_ENABLE_SHELL = "0"
MAL_MCP_ENABLE_STAGE_FETCH = "0"
MAL_MCP_ENABLE_SSE = "0"
MAL_MCP_SAMPLE_ROOT = 'C:\Samples'
MAL_MCP_OUTPUT_ROOT = 'C:\temp\mal_mcp'
```

Restart Codex and open `/mcp` to confirm the connection. If startup fails, [test the pinned install](docs/installation.md#use-a-pinned-revision-with-uvx) in PowerShell. The [configuration guide](docs/configuration.md) covers local installs and timeouts.

### 2. Prepare a benign file

In PowerShell on the VM, copy Windows Notepad and record its SHA-256. The copy refuses to overwrite an existing file.

```powershell
$folder = 'C:\Samples'
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$sample = Join-Path $folder 'notepad-demo.exe'
[System.IO.File]::Copy("$env:WINDIR\System32\notepad.exe", $sample, $false)
Get-FileHash -LiteralPath $sample -Algorithm SHA256
```

### 3. Ask your client

> Use mal-mcp to run `get_file_hash` on `C:\Samples\notepad-demo.exe`. Show the SHA-256 without launching the executable.

Compare it with the PowerShell result above. Your Windows build may differ from the example. If the hashes match, try the `triage_full` prompt at the top of this page. Use the returned paths to open `report.txt` or `report.json`. A stage marked `ok` returned usable output. It gives no safety verdict.

## Where to go next

| Goal | Guide |
| --- | --- |
| Install, update or run the offline tests | [Installation](docs/installation.md) |
| Connect a client or choose YARA rules | [Configuration](docs/configuration.md) |
| Interpret a report or review existing behavioral evidence | [Usage](docs/usage.md) |
| Try more analysis questions | [Copyable prompts](examples/sample-prompts.md) |
| Look up a tool and its feature gate | [Tool reference](docs/tools.md) |
| Diagnose missing tools, timeouts or partial reports | [Troubleshooting](docs/troubleshooting.md) |

## Safety and limitations

Use only authorized files in an isolated, disposable VM. Leave live execution, shell access, and guarded stage retrieval disabled for static work. Treat all sample-derived text as untrusted data. Some tools inspect the host even with those features disabled.

The server runs locally. Your MCP client may send tool results to a model provider. Review client settings and redact sensitive evidence before sharing. For the scope of each check and the limitations of PID attribution, see [Reading the evidence](docs/usage.md#reading-the-evidence).

[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)

Third-party analysis tools retain their own licenses. The repository does not bundle those binaries. The author (8uggy-sec) assumes no liability for misuse, data loss, system compromise or other damage resulting from this software.

[![MCP Badge](https://lobehub.com/badge/mcp/8uggy-sec-mal-mcp)](https://lobehub.com/mcp/8uggy-sec-mal-mcp)
[![Listed on Best MCP](https://bestmcp.it/badge/listed.svg)](https://bestmcp.it/security/mal-mcp/)
[![Glama](https://img.shields.io/badge/Glama-Listed-6366F1)](https://glama.ai/mcp/servers/8uggy-sec/mal-mcp)
[![AgentRank](https://img.shields.io/badge/AgentRank-Listed-0EA5E9)](https://agentrank-ai.com/tool/8uggy-sec--mal-mcp/)
