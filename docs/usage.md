# Your first analysis

[Home](../README.md) · [Configure a client](configuration.md) · [Prompts](../examples/sample-prompts.md) · [Troubleshooting](troubleshooting.md)

This walkthrough uses a **copy of Windows Notepad**. You will compare two hashes, run eight static checks and interpret a finding that could look suspicious in isolation. Nothing in the walkthrough requires launching the file.

## 1. Confirm the connection

After [installing the server](installation.md) and [connecting your client](configuration.md), check the tool inventory. If you followed the [static-only quickstart](../README.md#quickstart), confirm that the client can see `get_file_hash` and `triage_full`, then continue to step 2. In the full profile, use this prompt.

> Use `check_flarevm_status`. Report which of Sigcheck, Detect It Easy, capa and FLOSS are available. Omit my hostname and local installation paths.

The check reports available programs. It cannot guarantee that each program will work on a particular file. If an external program is missing, you can still compare hashes. The status tool itself returns host information, so check your client's data handling before using it on a sensitive VM.

## 2. Check file identity

In PowerShell, create a fresh copy of Notepad. If you already have a verified demo copy, skip the copy step and compare its SHA-256.

```powershell
$folder = 'C:\Samples'
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$sample = Join-Path $folder 'notepad-demo.exe'
[System.IO.File]::Copy("$env:WINDIR\System32\notepad.exe", $sample, $false)
Get-FileHash -LiteralPath $sample -Algorithm SHA256
```

Now check the same file in your client.

> Use only `get_file_hash` on `C:\Samples\notepad-demo.exe`. Return the SHA-256 and size in bytes. Do not run the executable.

Compare SHA-256 values from your own two checks, ignoring letter case. If they differ, verify the path and file contents before continuing. The hash in this repo comes from a specific Windows build.

When using a tool inspector, choose `get_file_hash` and pass the following arguments. The same object works for `pe_info`, `sigcheck_analyze`, `yara_scan` and `triage_full`.

```json
{
  "file_path": "C:\\Samples\\notepad-demo.exe"
}
```

## 3. Run static triage

> Run `triage_full` once on `C:\Samples\notepad-demo.exe`. Do not launch the executable. List all eight stages and their outcomes. Show the two saved report paths, flag any missing tools, and separate observed facts from hypotheses.

The server runs the stages sequentially. A run can take several minutes. Read the stage results even if the overall status is `ok`.

| Stage | Question it can answer | Observation from the example |
| --- | --- | --- |
| Hashes | Which bytes did we inspect? | 200,704 bytes, SHA-256 starting `da5807bb` |
| Signature | What did Sigcheck report? | Signed, publisher Microsoft Windows |
| PE | What kind of executable is this? | AMD64 GUI program with seven sections |
| DIE | Which build tools might have produced it? | Microsoft Visual C/C++ |
| Entropy | How do the sections differ? | `.text` entropy 6.27, `.data` entropy 1.81 |
| CAPA | What capabilities does the code suggest? | Clipboard Data, T1115 |
| FLOSS | Which strings support that observation? | `OpenClipboard` and `CloseClipboard` |
| YARA | Which rules ran and what matched? | Zero matches against two bundled structural checks |

### What the clipboard result means

The capability and the API names are consistent with a text editor supporting paste. This static run provides no record of a clipboard read or data transfer. Likewise, a signature and zero YARA matches do not establish safety. Check the [rules source](configuration.md#yara-rules) before describing coverage.

## Reading the evidence

Open the **Saved** paths returned by the tool. Each run uses a different directory, normally `C:\temp\mal_mcp\runs\<run-id>\`. The MCP preview can shorten long stages. The saved reports include the redacted stage output before preview limits. Individual tools may still limit their own output.

- [report.txt example](../examples/static-analysis-report.txt) shows what to read first.
- [report.json example](../examples/static-analysis-report.json) shows each stage's `name`, `scope`, `status`, `output` and `elapsed_ms`.

Both examples are excerpts of one real run. The file path was normalized, long output shortened and wrapper metadata omitted. The [visual summary](screenshots/notepad-triage.png) shows the same excerpts. The server writes text and JSON.

| Stage status | What to do |
| --- | --- |
| `ok` | Read the result. A completed check is only evidence within its scope. |
| `not_applicable` | The check does not apply to the input format. It contributes no findings and does not count as a failure. |
| `partial` | Identify the missing observations before drawing conclusions. |
| `unavailable` | Check the named dependency and restart the server after installing it. |
| `skipped` | Read the reason. A disabled feature can be intentional. |
| `timeout` | The tool exceeded its time limit. Check the [stage and client timeouts](troubleshooting.md#a-hash-works-but-full-triage-times-out). |
| `failed` | Inspect the error, path or rule configuration. |

To inspect the bundled JSON example in PowerShell, run this from the repository root. For a new run, substitute the exact `report.json` path returned by your client.

```powershell
$report = Get-Content -LiteralPath .\examples\static-analysis-report.json -Raw -Encoding UTF8 | ConvertFrom-Json
$report.stages | Select-Object name, scope, status, elapsed_ms
$report.stages | Where-Object status -ne 'ok' | Select-Object name, output
($report.stages | Where-Object name -eq 'YARA').output
```

The Notepad excerpt uses `null` for timings that were not recorded. Try the [illustrative partial report](../examples/README.md#missing-floss) with the same commands to see how a missing tool affects coverage. An explicit unsigned result from Sigcheck can complete successfully. Review the signature field separately from the stage status.

Check both saved paths. If one format fails to save, the client and the surviving report mark an otherwise successful run `partial`. JSON lists export errors in `write_errors`. A failed analysis stays `failed`. A standalone tool may save a longer result under `evidence\<id>.txt`.

## Review a text script

For a VBScript file, select **Tools → generate_ioc_report** in MCP Inspector. Enter the full path in `file_path` and select **Execute Tool**. Use `strings_extract` for printable text or `triage_full` for a stage-by-stage report. Keep the server in the [static-only profile](configuration.md#static-only-profile).

Use **Tools → vbs_analyze** to run [optional VBScript analysis](installation.md#optional-vbscript-support) on a text `.vbs` file. The IOC report includes suspicious keywords and candidate indicators when oletools is available. Missing oletools is reported as an incomplete check.

Read **VBScript findings** first. The report cites source lines for common Windows Script Host calls that start PowerShell. If a call references a separate PowerShell script, the report marks coverage as `partial` and lists the path for review. mal-mcp does not open the referenced file automatically. Analyze an authorized copy separately under the sample root. The pattern check reads up to 1 MiB of source and can miss dynamically constructed commands.

The server checks the extension and a bounded content sample. For recognized text scripts, full triage adds Strings and marks capa, FLOSS, PE headers and PE section entropy as `not_applicable`. VBScript triage also adds source line findings and optional oletools findings. The bundled PE-only YARA rules also show `not_applicable`. Configured rules still run. An `ok` report means the applicable checks finished. Script strings alone cannot establish that commands ran or URLs were contacted.

## Standalone IOC reports

Omit `output_path` to give each `generate_ioc_report` call a separate directory under `runs`. Use the returned Markdown path. A custom path must be inside the output root and must be unused. If it already exists, the tool refuses to overwrite it.

Treat embedded strings as candidates. A missing Strings or capa result leaves a coverage gap. The parser filters common XML schema hosts, dotted fragments within longer identifiers and bare single-label HTTP hosts without a port or path. Review original evidence when those forms matter.

## Multi-stage reports

`multistage_static_triage` saves `report.json` and `report.md`. Review `gaps` in JSON or **Unresolved Gaps and Notes** in Markdown. Two conditions can make the result `partial` even when the individual checks completed.

- If the 50-stage limit leaves work in the queue, the report counts the unique candidates left unanalyzed. The initial file counts toward the limit. Duplicate files share a stage and retain their parent links.
- If saving `evidence.txt` fails, the affected stage is `partial` and its `evidence_path` is empty. The gap identifies the stage and the error type.

## Review a saved capture

Use a benign, authorized PCAP or PCAPNG file under `MAL_MCP_OUTPUT_ROOT`. The [static-only profile](configuration.md#static-only-profile) includes `pcap_analyze`. If you use a client tool allowlist, include that tool. This workflow needs TShark and a saved file. It does not start a capture or simulate a network service.

> Use only `pcap_analyze` on `C:\temp\mal_mcp\demo.pcapng`. List DNS queries, cleartext HTTP requests, TLS server names and destinations. Cite the first frame for each observation. Keep indicators defanged and explain any missing coverage.

| Evidence | How to interpret it |
| --- | --- |
| DNS query | The capture contains a question. Check the response before claiming resolution. |
| HTTP request | Review the method, host and path. The summary omits query parameters. |
| TLS server name | A visible name in a handshake can identify the requested service. Encrypted content can remain unknown. |
| TCP or UDP destination | A packet was addressed to that IP and port. It could be a reply or belong to another process. Check direction and the rest of the exchange. |

The analyzer disables [TShark name resolution](https://www.wireshark.org/docs/man-pages/tshark.html) with `-n`. It summarizes the first occurrence of each field per frame, up to 50,000 frames. Additional frames, malformed records and header-only captures produce a `partial` result when some evidence can be reported. A TShark failure or timeout leaves coverage unknown. Preserve the original capture locally because it may contain private data.

In the full profile, `monitor_network` polls socket states and compares the host DNS cache before and after the window. Short connections may be missed. The DNS cache is shared across processes. The separately gated `wireshark_capture` requires an unused output path and verifies that TShark can read a packet. The behavioral playbooks do not automatically start it.

## Review an existing behavioral report

Check the **Observation window** stage for requested and elapsed time. A short memory scan leaves the remaining time for process observations. Elapsed time measures the monitoring window. It cannot establish that the target stayed alive throughout the run.

For a previously authorized run, inspect `cleanup` first. An empty cleanup object is normal in a static report. For a monitored run, check `target_terminated` and `capture_stopped_and_exported`. Treat missing or false values as unresolved. Follow the lab's recovery procedure before reusing the VM.

ProcMon summarizes observed process IDs. Short-lived children can escape polling and Windows can reuse IDs. Along with TCP and UDP counts, the report shows up to 25 matching network events with available paths, results and CSV line numbers. Check these against the original CSV and packet timestamps before attributing host traffic to a process.

Host memory observations, recent file changes and registry differences can include unrelated activity. The snapshot covers HKCU, HKLM Run and RunOnce, scheduled tasks and service status. A change in the same time window is a lead to verify.

## Review a report with your client

If the client exposes MCP prompts, choose `review_evidence` after providing a redacted report. If it exposes resources, read `mal-mcp://docs/safety` for general guidance. Otherwise use the [plain-language prompts](../examples/sample-prompts.md). Never paste raw dumps, registry exports, credentials or private sample data into a hosted client.
