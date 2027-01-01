# Contributing

Contributions to `mal-mcp` are welcome. Open an issue to discuss a substantial change before preparing a pull request.

## Scope and safety

- Keep changes focused on Windows FLARE-VM malware analysis and MCP client integration.
- Do not include malware samples, credentials, private data, or proprietary analysis-tool binaries.
- Use benign or synthetic files for tests and examples. Do not run suspicious samples on a production system.
- Preserve the default-off gates for dynamic execution and shell tools. Explain any proposed security-sensitive behavior change in the pull request.
- Report security vulnerabilities using the private process in [SECURITY.md](SECURITY.md), rather than a public issue.

## Development and checks

Use a [Windows x64 environment with Python 3.10–3.13](docs/installation.md#compatibility). Install the project and optional test dependencies from the repository root.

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

From a full checkout with tags, run `python -I scripts/check_metadata.py` with Python 3.11 or newer. The check uses the standard library and Git. It reads the source without importing mal-mcp or starting analyzers.

1. Before tagging, reconcile `pyproject.toml`, `_version.py` and `lhm.plugin.json`. Review the tool reference and changelog against the actual changes. Keep installation examples pinned to the previous stable release until the new tag exists.
2. After CI passes and the release is approved, tag the reviewed commit as `vX.Y.Z`. Include only changes in that tag in its release notes.
3. In a follow-up change, use the tag's full commit ID in the README, installation and client guides, and LobeHub deployment arguments. Update the README release link and check the documented counts for both profiles.
4. Run the metadata check again. It uses the highest stable version tag reachable from `HEAD`. Review the current manifest before updating the existing LobeHub listing. The v1.1.0 tag predates a correction to the supported deployment fields.
