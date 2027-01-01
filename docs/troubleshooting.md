# Troubleshooting

[Home](../README.md) · [Installation](installation.md) · [Client setup](configuration.md) · [Usage](usage.md)

Start with the first check that fails. Keep shell and live execution disabled while diagnosing a static run.

## Installation tries to compile yara-python

Check the Python version used by your client or virtual environment. On Windows x64, use the [Python 3.13 setup](installation.md#if-python-314-or-newer-is-your-default) for a prebuilt YARA wheel. Keep `"--python", "3.13"` before `"--from"` in the uvx arguments. Check that the client uses the same configuration as the successful terminal test.

## The client cannot find mal-mcp

1. Check that the client and the MCP process run in the same Windows VM. A remote client cannot use the VM's local paths automatically.
2. For a source installation, run the checks below. For uvx, use the [pinned install check](installation.md#use-a-pinned-revision-with-uvx).
3. Check the client's configuration file, reload it and start a new session. In Codex, use `/mcp` and check the server name.

```powershell
Test-Path -LiteralPath 'C:\Tools\mal-mcp\.venv\Scripts\mal-mcp.exe'
& 'C:\Tools\mal-mcp\.venv\Scripts\python.exe' -m pip check
& 'C:\Tools\mal-mcp\.venv\Scripts\mal-mcp.exe' --check
```

If the executable is missing, run the [source installation](installation.md#install-from-source) in that checkout. If the client cannot find `uvx`, run `(Get-Command uvx).Source` in PowerShell and use the returned absolute path as the executable.

## The server exits or waits silently

`--check` and `--status` print diagnostics and exit. Remove those arguments from the client's launch command. Keep `--static-only` for the restricted profile. The server waits for a client on stdio.

If you need a graphical connection test without an LLM, use the [MCP Inspector](https://modelcontextprotocol.io/docs/tools/inspector) with Node.js and npm installed. Connect to the same executable and environment as your client. List tools and try only `get_file_hash` with the [benign test file](usage.md#2-check-file-identity). Keep the Inspector URL private.

## I see fewer tools than expected

| Tools | What to check |
| --- | --- |
| 15 | The [quickstart](../README.md#quickstart) uses `--static-only`. The full profile registers 54 tools. |
| 7 | The [full-profile Codex example](configuration.md#codex) limits the client to seven tools. |
| 53 | Check the Git revision in your client's arguments. An older 1.1.0 build predates `vbs_analyze` and the static-only profile. Update the [uvx pin](configuration.md#using-uvx) and restart the client. |

Compare the server's `--status` output with your client's tool permissions. In the full profile, a [gated tool](tools.md) can appear in the list even when the server refuses to run it.

## The file is missing or access was refused

Check the exact path inside the VM. Use an absolute local path in the configured sample directory. A static check may also accept a generated file under the output root. An offline PCAP must be under the output root. Network shares and Windows device paths are rejected.

```powershell
Test-Path -LiteralPath 'C:\Samples\notepad-demo.exe' -PathType Leaf
Get-FileHash -LiteralPath 'C:\Samples\notepad-demo.exe' -Algorithm SHA256
```

If the demo copy already exists, verify its hash or choose a new filename and update the prompt. The walkthrough refuses to overwrite existing files.

## capa rejects a VBScript file

[capa's supported inputs](https://github.com/mandiant/capa#readme) exclude raw VBScript source. An older server may report exit code 16 for an unsupported format. Increasing the timeout will not add script support. Reconnect to the updated local server and use [script triage](usage.md#review-a-text-script). For a recognized text script, the capa stage will show `not_applicable`.

## A hash works but full triage times out

- If startup fails, preinstall the pinned package or check the executable path.
- If the session connects but `triage_full` times out, check the client tool timeout. Codex uses seconds. OpenCode V2 uses milliseconds. The [examples](configuration.md) allow ten minutes per call.
- If one stage reports `timeout`, inspect its output and `elapsed_ms`. The server accepts [capa and FLOSS timeouts](configuration.md#paths-and-feature-gates) independently of the client. Restart the server after editing its configuration.

## A capture is empty or incomplete

Check `--static-only --status` for TShark. Confirm that `pcap_analyze` received an existing file under the output root. A missing file, unreadable packet stream and a valid capture without matching DNS or HTTP traffic have different meanings. Read the status and frame count first.

For an authorized live capture in the full profile, use a fresh destination each time. Review the original file separately when verification fails. Keep partial data separate from completed recordings.

## A report says partial or unavailable

Read the stage table and check both saved paths. You can inspect the [JSON with PowerShell](usage.md#reading-the-evidence). Missing Sigcheck, Detect It Easy, capa or FLOSS can leave gaps even when hashing works. Check availability with `--static-only --status` or, in the full profile, `check_flarevm_status`. Correct the dependency in the VM and restart the MCP client.

If YARA fails, check that the [configured rules](configuration.md#yara-rules) exist and compile. If the report names the bundled PE baseline, no installed rule set was selected. Zero matches are meaningful only for the rules that ran.

If writing a report failed, check free space, permissions and the configured output directory. Preserve the original artifacts. A saved report can show successful checks even if its companion file could not be written.

## I need help with a failure

Include your Windows and Python versions, the mal-mcp revision, client, affected stage and a sanitized error message. Use a benign reproduction. Keep samples, private paths and raw reports out of public issues. Follow the [security policy](../SECURITY.md) for suspected vulnerabilities.
