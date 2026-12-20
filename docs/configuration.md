# Connect an MCP client

[Home](../README.md) · [Installation](installation.md) · [Usage](usage.md) · [Troubleshooting](troubleshooting.md)

Choose the section for your client. The examples use the [source installation](installation.md#install-from-source) at `C:\Tools\mal-mcp`. Change the executable path if your checkout is elsewhere. For a pinned installation, see [Using uvx](#using-uvx).

Keep one `mal-mcp` entry per client. Merge it into any existing server list, preserving other servers and settings. Restart the client after editing. The examples set the execution, shell and HTTP event-stream flags to zero explicitly because the server also checks Windows user environment settings when a flag is absent.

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

Run `codex mcp get mal-mcp` in PowerShell to check the registered command. In a new Codex session use `/mcp`, then ask for a hash. The seven allowed tools cover the [sample prompts](../examples/sample-prompts.md). The server itself registers 53 tools. Adjust the allowlist deliberately if you need other capabilities.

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

Use this command and argument list instead of the virtual environment executable. Keep the same environment settings. The first launch needs network access to fetch dependencies.

```json
{
  "command": "uvx",
  "args": [
    "--from",
    "git+https://github.com/8uggy-sec/mal-mcp.git@e44758955abe26364686b1688bee98a961a6fc7b",
    "mal-mcp"
  ]
}
```

For Claude Desktop or Cursor, replace only `command` and `args` in the server object. In OpenCode, use a single array containing `"uvx"` followed by the three arguments. For Codex, replace the `command` line in the [Codex example](#codex) with these two lines. Keep the timeouts, tool list and environment table.

```toml
command = "uvx"
args = ["--from", "git+https://github.com/8uggy-sec/mal-mcp.git@e44758955abe26364686b1688bee98a961a6fc7b", "mal-mcp"]
```

## Paths and feature gates

| Setting | Default | Effect |
| --- | --- | --- |
| `MAL_MCP_SAMPLE_ROOT` | `C:\Samples` | Root for input files. Selected static checks also accept artifacts under the output root. |
| `MAL_MCP_OUTPUT_ROOT` | `C:\temp\mal_mcp` | Root for reports and generated files. Supply matching paths for tools that have fixed default output arguments. |
| `MAL_MCP_YARA_RULES` | Unset | Local rule file or directory for the YARA stage. |
| `MAL_MCP_ENABLE_DYNAMIC` | `0` | Gates live playbooks and selected monitoring, memory and debugger tools. |
| `MAL_MCP_ENABLE_SHELL` | `0` | Gates the PowerShell and CMD tools separately. |
| `MAL_MCP_ENABLE_STAGE_FETCH` | `0` | Gates guarded HTTPS retrieval of candidate stages for static analysis. Fetched artifacts are never executed. |
| `MAL_MCP_ENABLE_SSE` | `0` | Gates the optional SSE transport. These examples use stdio. |

A feature gate applies only to the marked tools in the [reference](tools.md). Even with these flags at zero, other tools can read host information or write files. Restrict client permissions too. Only consider live analysis with explicit authorization in a disposable, isolated VM. Keep shell access disabled for the walkthrough.

## YARA rules

Set `MAL_MCP_YARA_RULES` in the server's environment to a trusted local file or directory. For example, in the Codex environment table add `MAL_MCP_YARA_RULES = 'C:\Tools\lab-rules'` only if that directory contains rules.

1. A `yara_scan` call may supply a single inline rule string or an explicit path.
2. Otherwise the server uses `MAL_MCP_YARA_RULES` if set. A missing, empty or invalid configured ruleset fails the stage.
3. Without a configured path it checks `C:\Tools\yara\rules` and `C:\ProgramData\chocolatey\lib\yara\rules` for `.yar` and `.yara` files recursively.
4. If it finds no installed rules, it uses the two bundled PE structural checks. Look for `Rules Source` in the report. These checks look for writable executable sections and entry points outside sections. They do not identify malware families.
