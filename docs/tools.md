# Tool reference

[Home](../README.md) · [Usage](usage.md) · [Client setup](configuration.md) · [Prompts](../examples/sample-prompts.md)

The full server registers 54 tools. The [static-only profile](configuration.md#static-only-profile) registers 15 and narrows several input schemas. Clients can expose a smaller selection. The [server definitions](../server.py) specify the arguments and feature gates. Request the tool list from your running server to verify its exact schemas.

- **Dynamic** requires `MAL_MCP_ENABLE_DYNAMIC`.
- **Shell** requires `MAL_MCP_ENABLE_SHELL`.
- **Stage fetch** requires `MAL_MCP_ENABLE_STAGE_FETCH`.
- **—** means none of those feature gates applies. The tool may still inspect host data, write files or start an external utility.

For the first run, use `get_file_hash` and `triage_full` with the [Notepad example](usage.md). Do not enable additional features just to complete the example.

## Host and file checks

| Tool | Gate | Purpose |
| --- | --- | --- |
| `check_flarevm_status` | — | Summarize host resources and availability of external tools. |
| `execute_powershell` | Shell | Run a PowerShell command on the VM. |
| `execute_cmd` | Shell | Run a CMD command on the VM. |
| `get_file_hash` | — | Compute the file size, MD5, SHA-1 and SHA-256. |
| `read_file_hex` | — | Inspect a bounded byte range as hexadecimal and text. |
| `list_processes` | — | List processes with optional name or PID filtering. |

## Static file analysis

| Tool | Gate | Purpose |
| --- | --- | --- |
| `die_analyze` | — | Identify likely compilers and packers with Detect It Easy. |
| `floss_extract_strings` | — | Extract strings with FLOSS. Decoded string emulation is off by default. |
| `vbs_analyze` | — | Review text VBScript for suspicious keywords and candidate indicators. Requires the [optional oletools dependency](installation.md#optional-vbscript-support). |
| `capa_analyze` | — | Identify capabilities in supported binaries. For [text scripts](usage.md#review-a-text-script), use `generate_ioc_report`. |
| `yara_scan` | — | Scan one file with the selected or bundled rules. |
| `strings_extract` | — | Extract printable strings with Sysinternals Strings. |
| `sigcheck_analyze` | — | Inspect file signatures, publisher and version information. |
| `entropy_analysis` | — | Compare entropy and permissions across PE sections. |
| `pe_info` | — | Inspect PE headers, imports, exports, mitigations and section information. |
| `dnspy_decompile` | — | Write decompiled .NET source to an output directory. |

## Processes and system changes

| Tool | Gate | Purpose |
| --- | --- | --- |
| `procmon_start` | Dynamic | Start host-wide Process Monitor capture to a PML file. |
| `procmon_stop` | Dynamic | Stop capture, export a CSV and summarize operations. |
| `procmon_export_csv` | Dynamic | Convert a saved PML file to CSV. |
| `process_info` | — | Read a process's parent, command line, threads, memory and sockets. |
| `detect_dropped_files` | — | List recent file changes in selected host directories, regardless of which process made them. |
| `regshot_snapshot` | Dynamic | Record or compare registry, scheduled task and service snapshots. |

## Network evidence

| Tool | Gate | Purpose |
| --- | --- | --- |
| `network_connections_list` | — | List current host sockets and owning processes. |
| `monitor_network` | — | Sample TCP/UDP socket states and compare the host DNS cache before and after the window. |
| `wireshark_capture` | Dynamic | Record host packets with TShark to an unused path. Verify a frame is readable. |
| `pcap_analyze` | — | [Review an offline capture](usage.md#review-a-saved-capture) under the output root. Report DNS, HTTP, TLS SNI and destinations with frame references. |

## Memory and file artifacts

| Tool | Gate | Purpose |
| --- | --- | --- |
| `pe_sieve_scan` | Dynamic | Inspect a process for memory modifications using PE-sieve. |
| `hollows_hunter_scan` | Dynamic | Review running processes with Hollows Hunter. |
| `procdump_process` | Dynamic | Write a process memory dump. Treat dumps as sensitive data. |
| `de4dot_deobfuscate` | — | Process a .NET assembly with de4dot. |
| `extract_pe_overlay` | — | Inspect and extract appended PE data. |
| `upx_unpack` | — | Attempt decompression of a UPX-packed file. |
| `unpack_detect_and_try` | — | Identify supported packed formats and attempt extraction. |
| `injection_scan_all` | Dynamic | Combine memory scan results for review. |

## Debuggers and integrations

| Tool | Gate | Purpose |
| --- | --- | --- |
| `x64dbg_load` | Dynamic | Open a file in the appropriate x64dbg debugger. |
| `x64dbg_attach` | Dynamic | Attach the debugger to a running process. |
| `x64dbg_generate_script` | — | Prepare a debugger script file. |
| `x64dbg_run_script` | Dynamic | Save a debugger script and return loading instructions. |
| `scdbg_emulate_shellcode` | — | Analyze a byte sequence with the scdbg emulator. |
| `blobrunner_prepare` | Dynamic | Prepare a local debugger workflow for raw bytes. |
| `cutter_load` | Dynamic | Open the selected file in Cutter. |
| `ida_status` | — | Check the local IDA bridge port and installed application paths. |
| `dnspy_status` | — | Check the local dnSpy bridge port and installed application paths. |
| `ida_launch_and_wait` | Dynamic | Open IDA with a file and wait for the bridge port. |

## Playbooks and reporting

| Tool | Gate | Purpose |
| --- | --- | --- |
| `triage_full` | — | Save JSON and text reports. Run eight checks on PE files and include printable strings for text scripts. |
| `execute_with_monitoring` | Dynamic | Run a target under process supervision and collect ProcMon evidence. |
| `behavioral_full` | Dynamic | Add snapshots and a memory check to monitored execution. |
| `autoruns_analyze` | — | Summarize startup entries reported by Sysinternals Autoruns. |
| `persistence_audit` | — | Review host startup settings, services and scheduled tasks. |
| `generate_ioc_report` | — | Save [candidate indicators](usage.md#standalone-ioc-reports) to a new Markdown file per run. Existing files are preserved. |
| `unpack_and_triage` | — | Attempt extraction and run static triage on the resulting file or original input. |
| `extract_stage_candidates` | — | Statically extract embedded PE/ZIP/resource/overlay candidates with offsets, hashes, provenance, and defanged IOCs. |
| `fetch_stage_static` | Stage fetch | Retrieve one HTTPS URL into the output workspace for static analysis only. Blocks private/local addresses, validates redirects, enforces limits, and never executes. |
| `multistage_static_triage` | Stage fetch for external retrieval | Recursively analyze extracted stages with depth limits, hash deduplication, stage graph, signature/behavior summaries, and defanged IOC rollup. |

## Prompt and resource

- `review_evidence` asks the model to check the supplied evidence, flag gaps and separate observations from inferences.
- `mal-mcp://docs/safety` returns a read-only account of the defaults. It does not inspect the current host settings.
