# Changelog

Changes below are based on commits reachable from the current `main` branch. Entries are grouped under Unreleased until a corresponding release is published.

## Unreleased

### Added

- Added the `review_evidence` prompt and the read-only `mal-mcp://docs/safety` resource.
- Added a stdio discovery test for server metadata, registered tools, prompts, and resources.
- CI tests mock external analysis-tool runners so the unit suite can run in GitHub Actions without those tools installed.

### Changed

- The MCP handshake reports the application version instead of the Python SDK version.
- Removed the two FakeNet tools, updated ProcMon session handling, and allowed static checks of output artifacts.
- The Windows ProcMon regression test now checks file identity across short and long path names.
- Standardized unavailable-tool errors and wrapped untrusted tool output.
- Synchronized `requirements.txt` with the runtime dependencies declared in `pyproject.toml`.
- Revised the README introduction, added marketplace and project badges, and clarified verification-script and setup guidance.

## Release history

The repository has a `v1.0.1` Git tag, but it points to a commit outside the current `main` history. No GitHub Release is currently published. No versioned changelog entry is assigned until that history is reconciled.
