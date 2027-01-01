<h1 align="center">mal-mcp</h1>

<p align="center">
  Analyze files, review packet captures and investigate malware behavior in a Windows FLARE-VM through MCP.
</p>

<p align="center">
  <a href="https://github.com/8uggy-sec/mal-mcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/8uggy-sec/mal-mcp/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/8uggy-sec/mal-mcp/releases/latest"><img alt="Latest stable release" src="https://img.shields.io/github/v/release/8uggy-sec/mal-mcp?color=167966"></a>
  <a href="docs/installation.md#compatibility"><img alt="Tested on Python 3.10 through 3.13" src="https://img.shields.io/badge/python-3.10--3.13-3776AB"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <br>
  <a href="https://lobehub.com/mcp/8uggy-sec-mal-mcp"><img alt="LobeHub" src="docs/badges/lobehub.svg"></a>
  <a href="https://bestmcp.it/security/mal-mcp/"><img alt="Best MCP" src="docs/badges/best-mcp.svg"></a>
  <a href="https://glama.ai/mcp/servers/8uggy-sec/mal-mcp"><img alt="Glama" src="docs/badges/glama.svg"></a>
  <a href="https://agentrank-ai.com/tool/8uggy-sec--mal-mcp/"><img alt="AgentRank" src="docs/badges/agentrank.svg"></a>
</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="docs/configuration.md">Clients</a> ·
  <a href="docs/tools.md">54 tools</a> ·
  <a href="examples/sample-prompts.md">Prompts</a> ·
  <a href="docs/troubleshooting.md">Help</a>
</p>

<a href="docs/usage.md">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/screenshots/notepad-triage.png">
    <img width="100%" src="docs/screenshots/notepad-triage.gif" alt="Windows Notepad static triage. All eight checks completed. Clipboard API names suggest paste support but cannot establish a clipboard read.">
  </picture>
</a>

<p align="center">
  <a href="docs/usage.md">Notepad walkthrough</a> ·
  <a href="docs/screenshots/notepad-triage.png">Still image</a> ·
  <a href="examples/static-analysis-report.txt">Text report</a> ·
  <a href="examples/static-analysis-report.json">JSON report</a>
</p>

## Quickstart

Use Git and [uv](https://docs.astral.sh/uv/getting-started/installation/) in an isolated Windows x64 FLARE-VM. The quickstart uses Python 3.13 for YARA support, even when your default Python is 3.14 or newer. uv can download that interpreter during setup. See [compatibility](docs/installation.md#compatibility) or [install from source](docs/installation.md#install-from-source).

**1. Check the static-only profile.** Run this in PowerShell to download [mal-mcp 1.1.0](https://github.com/8uggy-sec/mal-mcp/releases/tag/v1.1.0) at its release commit and inspect the configuration.

```powershell
$repo = 'git+https://github.com/8uggy-sec/mal-mcp.git'
$rev = '911d0610ddeb58d3c869e5325a531f4fba751cd5'
uvx --python 3.13 --from "$repo@$rev" mal-mcp --static-only --status
```

Look for `profile=static-only`, `transport=stdio`, 15 registered tools and all four feature flags disabled. The command exits after reporting which external programs it found.

**2. Connect your client.** Keep `--static-only` and omit `--status` so the server stays connected. See the [uvx setup guide](docs/configuration.md#using-uvx) for Codex, Claude, Cursor and OpenCode.

<details>
<summary>Claude Desktop and Cursor JSON</summary>

Merge the `mal-mcp` entry into your existing `mcpServers` object and restart the client. This example restricts the [LobeHub manifest's pinned build](lhm.plugin.json) to static analysis.

```json
{
  "mcpServers": {
    "mal-mcp": {
      "command": "uvx",
      "args": [
        "--python",
        "3.13",
        "--from",
        "git+https://github.com/8uggy-sec/mal-mcp.git@911d0610ddeb58d3c869e5325a531f4fba751cd5",
        "mal-mcp",
        "--static-only"
      ],
      "env": {
        "MAL_MCP_ENABLE_DYNAMIC": "0",
        "MAL_MCP_ENABLE_SHELL": "0",
        "MAL_MCP_ENABLE_STAGE_FETCH": "0",
        "MAL_MCP_ENABLE_SSE": "0"
      }
    }
  }
}
```

</details>

**3. Try a static scan.** [Copy Windows Notepad](docs/usage.md#2-check-file-identity) and send this prompt to your client.

> Run `triage_full` on `C:\Samples\notepad-demo.exe` without launching it. Which checks completed? Explain any clipboard findings and show the saved report paths.

FLOSS found `OpenClipboard` in the demo. A text editor uses the clipboard for paste. The string alone doesn’t prove that Notepad read the clipboard.

## What the reports show

Compare the [completed Notepad run with a partial report](examples/README.md). If FLOSS is unavailable, the report can still tell you which file was checked and which capabilities capa identified.

| Analysis | Evidence |
| --- | --- |
| [Static triage](docs/usage.md#3-run-static-triage) | Hashes, signatures, PE headers, compiler hints, entropy, capa, FLOSS and YARA. |
| [Multi-stage](docs/usage.md#multi-stage-reports) | Embedded files, links between stages and any files left unanalyzed. |
| [Indicators](examples/sample-prompts.md#create-a-standalone-ioc-report) | Defanged URLs, domains and IP addresses found in a file. |
| [Network traffic](docs/usage.md#review-a-saved-capture) | DNS, HTTP, TLS server names and destinations with frame numbers from a saved capture. |
| [Behavior](docs/usage.md#review-an-existing-behavioral-report) | Process activity, system changes and cleanup status from an authorized run. |

The [full profile](docs/tools.md) registers 54 tools. Both profiles include the `review_evidence` prompt for reviewing an existing report and the `mal-mcp://docs/safety` resource for safety guidance.

## Safety

The [static-only profile](docs/configuration.md#static-only-profile) limits the tools available to the client. External parsers still run with the server's Windows permissions and can write reports.

Analyze only authorized files in a disposable VM. Live execution, shell access and external stage retrieval are [disabled by default](docs/configuration.md#paths-and-feature-gates). An `ok` result means a check completed. It does not establish file safety.

Your [MCP](https://modelcontextprotocol.io/) client may send local tool results to a model provider. Treat sample output as untrusted. Review [where evidence goes](docs/privacy.md) before connecting a client to a sensitive case.

<details>
<summary>Licensing and research disclaimer</summary>

This project is for authorized research, analysis and education. The [MIT license](LICENSE) covers the orchestration code. Third-party tools retain their own licenses and are distributed separately. The author (`8uggy-sec`) assumes no liability for misuse, data loss, system compromise or other damages resulting from use of this software.

</details>

[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
