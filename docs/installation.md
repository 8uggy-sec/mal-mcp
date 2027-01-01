# Install mal-mcp on Windows

[Home](../README.md) · [Client configuration](configuration.md) · [First analysis](usage.md)

Run the server and the MCP client in the same Windows FLARE-VM. Use a disposable lab snapshot. The server uses standard input and output (stdio), so the client starts a local process when it connects. You do not need a listening port.

## Check prerequisites

Use PowerShell in the VM. Check that Git and a supported Python interpreter are available.

```powershell
git --version
py -3 --version
```

Python 3.10 or newer is required. The CI matrix covers 3.10 through 3.13. If the Windows Python launcher is missing, substitute `python` for `py -3` after checking `python --version`.

Choose **one** installation method. Both install the Python dependencies. External programs such as Sigcheck, Detect It Easy, capa and FLOSS come from your lab environment. You can try the hash, PE and bundled YARA checks before configuring those programs.

## Install from source

Choose this method for an editable checkout or if your client cannot find `uvx`. The client examples assume `C:\Tools\mal-mcp`. Change the path throughout if you use another directory.

```powershell
git clone https://github.com/8uggy-sec/mal-mcp.git C:\Tools\mal-mcp
Set-Location C:\Tools\mal-mcp
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\mal-mcp.exe --check
```

Already cloned the repo? Start at `Set-Location`. Reuse an existing project virtual environment if you have one. No activation is necessary.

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

Restart the client to load the new code. If Git reports a diverged branch, inspect your local commits before merging.

## Use a pinned revision with uvx

This runs the same Git revision as the [LobeHub manifest](../lhm.plugin.json). It requires Git and [uv](https://docs.astral.sh/uv/getting-started/installation/). The first launch downloads and builds the package. Do this during lab setup while downloads are available.

```powershell
uvx --version
$source = 'git+https://github.com/8uggy-sec/mal-mcp.git@4faca36a839cc57445c109781bcf2a9396dd5cfc'
uvx --from $source mal-mcp --status
uvx --from $source mal-mcp --static-only --status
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
