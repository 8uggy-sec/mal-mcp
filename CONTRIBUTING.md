# Contributing

Contributions to `mal-mcp` are welcome. Open an issue to discuss a substantial change before preparing a pull request.

## Scope and safety

- Keep changes focused on Windows FLARE-VM malware analysis and MCP client integration.
- Do not include malware samples, credentials, private data, or proprietary analysis-tool binaries.
- Use benign or synthetic files for tests and examples. Do not run suspicious samples on a production system.
- Preserve the default-off gates for dynamic execution and shell tools. Explain any proposed security-sensitive behavior change in the pull request.
- Report security vulnerabilities using the private process in [SECURITY.md](SECURITY.md), rather than a public issue.

## Development and checks

Use Python 3.10 or newer on Windows. Install the project and optional test dependencies from the repository root:

```powershell
python -m pip install -e ".[test]"
python -m unittest discover tests -v
python -m pip check
```

The unit suite uses the standard-library `unittest` runner. It does not require malware samples or the external analysis binaries. The separate `scripts/verify_all_tools.py` script performs live system operations and is intended only for an isolated FLARE-VM snapshot.

Before opening a pull request, check formatting and review the complete diff:

```text
git diff --check
git diff
```

## Pull requests

Describe the change and its user impact, list the checks you ran and their results, and call out documentation or security implications. Do not claim a check passed unless you ran it. For behavior changes, explain how the relevant safety gates and path restrictions remain effective.

## Releases

The project has not documented a release cadence. Before preparing a release, reconcile the version in `pyproject.toml` with the intended Git tag, add release notes based on merged changes, run the CI checks, and publish release notes only for changes actually included in that tag.
