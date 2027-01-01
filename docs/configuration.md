# Connect an MCP client

[Home](../README.md) · [Installation](installation.md) · [Usage](usage.md) · [Troubleshooting](troubleshooting.md)

Choose the section for your client. The examples use the [source installation](installation.md#install-from-source) at `C:\Tools\mal-mcp`. Change the executable path if your checkout is elsewhere. For a pinned installation, see [Using uvx](#using-uvx).

Keep one `mal-mcp` entry per client. Merge it into any existing server list, preserving other servers and settings. Restart the client after editing. The examples set all four feature flags to zero because the server also checks Windows user environment settings when a flag is absent.

<a id="static-only-source-profile"></a>

## Static-only profile

Use this profile for local file triage and [offline packet review](usage.md#review-a-saved-capture). Both the [pinned uvx build](installation.md#use-a-pinned-revision-with-uvx) and the [source installation](installation.md#install-from-source) support it. From a source checkout, compare the profiles in PowerShell.

```powershell
.\.venv\Scripts\mal-mcp.exe --status
.\.venv\Scripts\mal-mcp.exe --static-only --status
```

The first check shows the full profile and the flags inherited from that shell. The second must show `profile=static-only`, `transport=stdio`, **15 tools** and all four flags disabled. Both commands exit after locating external executables. Older builds can ignore an unknown option. If you see only a configuration OK message, check the revision before connecting.

For a Codex source install, use the following block. Keep `--status` out of the client arguments. Other clients can pass the same `--static-only` argument to the source executable.

```toml
[mcp_servers.mal-mcp]
command = 'C:\Tools\mal-mcp\.venv\Scripts\mal-mcp.exe'
args = ["--static-only"]
startup_timeout_sec = 120
tool_timeout_sec = 600

[mcp_servers.mal-mcp.env]
MAL_MCP_ENABLE_DYNAMIC = "0"
MAL_MCP_ENABLE_SHELL = "0"
MAL_MCP_ENABLE_STAGE_FETCH = "0"
MAL_MCP_ENABLE_SSE = "0"
MAL_MCP_SAMPLE_ROOT = 'C:\Samples'
MAL_MCP_OUTPUT_ROOT = 'C:\temp\mal_mcp'
```

The server registers only the following tools in this profile.

- File checks include `get_file_hash`, `pe_info`, `entropy_analysis`, `sigcheck_analyze`, `die_analyze`, `strings_extract`, `floss_extract_strings`, `capa_analyze`, `vbs_analyze` and `yara_scan`.
- Reports and stage analysis include `triage_full`, `generate_ioc_report`, `extract_stage_candidates` and `multistage_static_triage`.
- `pcap_analyze` reads an existing capture under the output root.

This profile forces the four gates off inside the server process, including when Windows user settings enable them. The server chooses YARA rules and report locations. It omits shell access, host inventories, live traffic collection, sample execution, stage downloads and SSE. Use `--status` in place of `check_flarevm_status` for the first step of the walkthrough.

External parsers still run with the server's Windows permissions and can write evidence. Keep the VM isolated and restrict the input and output directories. This profile does not configure the VM firewall.

## Codex

Edit `%USERPROFILE%\.codex\config.toml`. Use this block for the source install or apply the [uvx changes below](#using-uvx). Single-quoted TOML paths preserve Windows backslashes.

```toml
[mcp_servers.mal-mcp]
command = 'C:\Tools\mal-mcp\.venv\Scripts\mal-mcp.exe'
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

Run `codex mcp get mal-mcp` in PowerShell to check the registered command. In a new Codex session use `/mcp`, then ask for a hash. The seven allowed tools cover the [sample prompts](../examples/sample-prompts.md). The server itself registers 54 tools. Adjust the allowlist deliberately if you need other capabilities.

The 600-second per-call timeout gives full triage more time than the [Codex default](https://developers.openai.com/codex/mcp/). It does not extend deadlines inside individual tools.

## Claude Desktop and Cursor

Both use an `mcpServers` object. Use a single server entry inside that object.

- **Claude Desktop** uses `%APPDATA%\Claude\claude_desktop_config.json` on Windows. See [local server setup](https://modelcontextprotocol.io/docs/develop/connect-local-servers).
- **Cursor** supports `.cursor\mcp.json` in a project or `%USERPROFILE%\.cursor\mcp.json` for the user. See [Cursor MCP configuration](https://cursor.com/docs/context/mcp).

```json
{
  "mcpServers": {
    "mal-mcp": {
      "command": "C:\\Tools\\mal-mcp\\.venv\\Scripts\\mal-mcp.exe",
      "args": [],
      "env": {
        "MAL_MCP_ENABLE_DYNAMIC": "0",
        "MAL_MCP_ENABLE_SHELL": "0",
        "MAL_MCP_ENABLE_STAGE_FETCH": "0",
        "MAL_MCP_ENABLE_SSE": "0",
        "MAL_MCP_SAMPLE_ROOT": "C:\\Samples",
        "MAL_MCP_OUTPUT_ROOT": "C:\\temp\\mal_mcp"
      }
    }
  }
}
```

In JSON, type two backslashes for each path separator. Review the available tools in your client and limit approvals to the checks you intend to run.

## Claude Code

From the project where you want the connection, use the [Claude Code CLI](https://code.claude.com/docs/en/mcp) in PowerShell.

```powershell
claude mcp add --env MAL_MCP_ENABLE_DYNAMIC=0 MAL_MCP_ENABLE_SHELL=0 MAL_MCP_ENABLE_STAGE_FETCH=0 MAL_MCP_ENABLE_SSE=0 MAL_MCP_SAMPLE_ROOT=C:\Samples MAL_MCP_OUTPUT_ROOT=C:\temp\mal_mcp --transport stdio mal-mcp -- C:\Tools\mal-mcp\.venv\Scripts\mal-mcp.exe
claude mcp list
```

## OpenCode

For [OpenCode V2](https://opencode.ai/docs/mcp-servers/), merge this into the project's `opencode.jsonc`. V2 places entries under `mcp.servers`. The local command is an array, and timeouts use milliseconds.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "mal-mcp": {
        "type": "local",
        "command": [
          "C:\\Tools\\mal-mcp\\.venv\\Scripts\\mal-mcp.exe"
        ],
        "environment": {
          "MAL_MCP_ENABLE_DYNAMIC": "0",
          "MAL_MCP_ENABLE_SHELL": "0",
          "MAL_MCP_ENABLE_STAGE_FETCH": "0",
          "MAL_MCP_ENABLE_SSE": "0",
          "MAL_MCP_SAMPLE_ROOT": "C:\\Samples",
          "MAL_MCP_OUTPUT_ROOT": "C:\\temp\\mal_mcp"
        },
        "timeout": {
          "startup": 120000,
          "execution": 600000
        }
      }
    }
  }
}
```

Check the connection with `opencode mcp list`.

## Using uvx

The [quickstart](../README.md#quickstart) uses the static-only profile. For Claude Desktop or Cursor, replace the server's `command` and `args` with the values below. Keep the environment settings. The first launch needs network access to fetch dependencies.

```json
{
  "command": "uvx",
  "args": [
    "--python",
    "3.13",
    "--from",
    "git+https://github.com/8uggy-sec/mal-mcp.git@911d0610ddeb58d3c869e5325a531f4fba751cd5",
    "mal-mcp",
    "--static-only"
  ]
}
```

For OpenCode, use a single array containing `"uvx"` followed by all six arguments in order. For Codex, replace `command` and `args` in the [static-only example](#static-only-profile) with the following two lines. Keep the timeouts and environment table.

```toml
command = "uvx"
args = ["--python", "3.13", "--from", "git+https://github.com/8uggy-sec/mal-mcp.git@911d0610ddeb58d3c869e5325a531f4fba751cd5", "mal-mcp", "--static-only"]
```

For the **full profile** used by the [LobeHub manifest](../lhm.plugin.json), omit the final `--static-only` argument. LobeHub imports the launch command and arguments without the environment block. Set all four [feature flags](#paths-and-feature-gates) to `0` in the client and check the [profile status](installation.md#use-a-pinned-revision-with-uvx) before connecting. Review client permissions before making additional tools available.

## Paths and feature gates

| Setting | Default | Effect |
| --- | --- | --- |
| `MAL_MCP_SAMPLE_ROOT` | `C:\Samples` | Root for input files. Selected static checks also accept artifacts under the output root. |
| `MAL_MCP_OUTPUT_ROOT` | `C:\temp\mal_mcp` | Root for reports and generated files. Supply matching paths for tools that have fixed default output arguments. |
| `MAL_MCP_YARA_RULES` | Unset | Local rule file or directory for the YARA stage. |
| `MAL_MCP_CAPA_TIMEOUT` | `300` | Seconds for one capa invocation. |
| `MAL_MCP_FLOSS_TIMEOUT` | `60` or `300` with decoded emulation | Seconds for one FLOSS invocation. An override applies to both modes. |
| `MAL_MCP_ENABLE_DYNAMIC` | `0` | Gates live playbooks and selected monitoring, memory and debugger tools. |
| `MAL_MCP_ENABLE_SHELL` | `0` | Gates the PowerShell and CMD tools separately. |
| `MAL_MCP_ENABLE_STAGE_FETCH` | `0` | Gates guarded HTTPS retrieval of candidate stages for static analysis. Fetched artifacts are never executed. |
| `MAL_MCP_ENABLE_SSE` | `0` | Gates the optional SSE transport. These examples use stdio. |

The server accepts integer timeouts from 1 to 1800 seconds. Static checks run sequentially. Allow time for the combined checks and report export in your client's per-call timeout. Check stage timings before increasing a limit.

In the full profile, a feature gate applies only to the marked tools in the [reference](tools.md). Even with these flags at zero, other tools can read host information or write files. Restrict client permissions too. Only consider live analysis with explicit authorization in a disposable, isolated VM. Keep shell access disabled for the walkthrough.

## YARA rules

Set `MAL_MCP_YARA_RULES` in the server's environment to a trusted local file or directory. For example, in the Codex environment table add `MAL_MCP_YARA_RULES = 'C:\Tools\lab-rules'` only if that directory contains rules.

1. A `yara_scan` call may supply a single inline rule string or an explicit path.
2. Otherwise the server uses `MAL_MCP_YARA_RULES` if set. A missing, empty or invalid configured ruleset fails the stage.
3. Without a configured path it checks `C:\Tools\yara\rules` and `C:\ProgramData\chocolatey\lib\yara\rules` for `.yar` and `.yara` files recursively.
4. If it finds no installed rules, it uses the two bundled PE structural checks. Look for `Rules Source` in the report. These checks look for writable executable sections and entry points outside sections. They do not identify malware families.
