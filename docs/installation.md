# Install mal-mcp on Windows

[Home](../README.md) · [Client configuration](configuration.md) · [First analysis](usage.md)

Run the server and the MCP client in the same Windows FLARE-VM. Use a disposable lab snapshot. The server uses standard input and output (stdio), so the client starts a local process when it connects. You do not need a listening port.

## Check prerequisites

Use PowerShell in the VM. Both installation methods need Git. The [uvx method](#use-a-pinned-revision-with-uvx) can fetch Python 3.13 for you.

```powershell
git --version
uvx --version
```

For a pip install, check `py -3.13 --version` instead of `uvx --version`. If the Windows launcher is missing, use the full path to a supported Python executable.

## Compatibility

Choose **one** installation method below. Both install the base Python packages. You can check a file's hash, PE headers and bundled YARA results before adding external programs.

| Component | When you need it | What has been checked |
| --- | --- | --- |
| Windows x64 FLARE-VM and standard CPython 3.10–3.13 | Python 3.13 is recommended for a new lab | [Windows CI](../.github/workflows/ci.yml) runs the test suite on 3.10–3.13 without a full FLARE-VM installation. |
| Git, plus either uv or pip | Git and uv for the pinned install, Git and pip for the editable clone | CI also checks cold uvx installs of the pinned release and checkout on a runner with Python 3.14 as the default. |
| `mcp>=1.30.0,<2.0.0`, `pefile`, `psutil`, `yara-python` | Required by [the package](../pyproject.toml) | CI checks dependencies and [MCP discovery over stdio](../tests/test_discovery.py). |
| Sigcheck, Detect It Easy (`diec.exe`), capa, FLOSS | Signature, DIE, CAPA and FLOSS stages of `triage_full` | All four returned results in the [Notepad example](../examples/static-analysis-report.json). External tool versions were not recorded in the excerpt. |
| Sysinternals Strings | `strings_extract` and the Strings stage for text scripts | `--status` looks for `strings.exe`. The Notepad example uses FLOSS instead. |
| TShark | `pcap_analyze` for saved captures | `--status` looks for `tshark.exe`. Check it separately with a [saved capture](usage.md#review-a-saved-capture). |
| `oletools>=0.60,<1` | Optional [VBScript analysis](#optional-vbscript-support) | The test extra includes it. The base install does not. |

`--status` looks for the six external programs above in known locations and on `PATH`. It does not run them. Restart the client after installation and inspect [stage results](usage.md#reading-the-evidence) to confirm coverage. Other tools in the [full profile](tools.md) may require additional utilities.

### If Python 3.14 or newer is your default

Keep your existing Python installation. The [published Windows x64 wheels for `yara-python` 4.5.4](https://pypi.org/project/yara-python/4.5.4/#files) cover standard CPython 3.10–3.13. A newer interpreter can trigger a native build that requires a C compiler. The uvx examples select 3.13 explicitly and leave the system default alone.

For source installs, use a separate 3.13 environment. If you only have a newer Python and already use uv, run `uv venv --python 3.13 --seed .venv` in a fresh checkout in place of the `py -3.13 -m venv` step below. Use a new environment name if `.venv` already belongs to another interpreter, and adjust the client path accordingly.

## Install from source

Choose this method for an editable checkout or if your client cannot find `uvx`. The client examples assume `C:\Tools\mal-mcp`. Change the path throughout if you use another directory.

```powershell
git clone https://github.com/8uggy-sec/mal-mcp.git C:\Tools\mal-mcp
Set-Location C:\Tools\mal-mcp
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\mal-mcp.exe --check
```

Already cloned the repo? Start at `Set-Location`. To use an existing 3.10–3.13 project environment, skip environment creation. No activation is necessary.

The last command prints `mal-mcp server configuration OK`. It checks that the entry point loads. Confirm the MCP connection and external tools separately with [the first analysis](usage.md).

Configure your client to launch `C:\Tools\mal-mcp\.venv\Scripts\mal-mcp.exe` with `--static-only` for the [restricted profile](configuration.md#static-only-profile) or no arguments for the full profile. Both `--check` and `--status` exit immediately.

### Update an existing checkout

Review local changes before pulling. The commands below assume you are on `main` with a clean working tree.

```powershell
Set-Location C:\Tools\mal-mcp
git status --short --branch
git pull --ff-only origin main
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\mal-mcp.exe --check
```

Restart the client to load the new code. Reinstalling the editable checkout refreshes the version and available extras in the package metadata. Check them with `.\.venv\Scripts\python.exe -m pip show mal-mcp`. If Git reports a diverged branch, inspect your local commits before merging.

## Use a pinned revision with uvx

The examples and the [current LobeHub manifest](../lhm.plugin.json) pin the commit tagged [v1.1.0](https://github.com/8uggy-sec/mal-mcp/releases/tag/v1.1.0). The pin fixes the server source. Package dependencies still resolve within the ranges in `pyproject.toml`. Install Git and [uv](https://docs.astral.sh/uv/getting-started/installation/) and do the first launch during lab setup while downloads are available.

```powershell
uvx --version
$source = 'git+https://github.com/8uggy-sec/mal-mcp.git@911d0610ddeb58d3c869e5325a531f4fba751cd5'
uvx --python 3.13 --from $source mal-mcp --status
uvx --python 3.13 --from $source mal-mcp --static-only --status
```

Both commands should report version `1.1.0` and exit. Check for 54 registered tools in the full profile and 15 in the static-only profile. The latter must show all four flags disabled.

Follow the [uvx settings for your client](configuration.md#using-uvx). A pinned install stays on that revision even when you update a local clone. To upgrade, review the new revision and change the commit in the client's arguments.

## Optional VBScript support

Both profiles register `vbs_analyze`. It needs `oletools` in the server's Python environment. The base installation omits this dependency.

For a source installation, run `.\.venv\Scripts\python.exe -m pip install -e ".[vbscript]"` from the checkout. For uvx, insert `"--with", "oletools>=0.60,<1"` before `"--from"` in your client's argument list. Restart the client after updating its configuration.

## Optional checks for contributors

From the source checkout, install the test dependencies and run the offline unit and regression suite.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m unittest discover tests -v
```

The separate `scripts/verify_all_tools.py` script performs live operations, including packet capture and process monitoring. It is unsuitable for a first connection check. See [Contributing](../CONTRIBUTING.md) for the test policy.
