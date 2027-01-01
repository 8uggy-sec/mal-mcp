# Changelog

Changes are grouped by release and drawn from the history of `main`.

## Unreleased

- Selected Python 3.13 in the uvx examples and LobeHub command so Windows x64 users with newer Python defaults can use a prebuilt YARA wheel.
- Added clean Windows uvx installation checks for the pinned release and source checkout. Pinned GitHub Actions to full commit IDs.

- Corrected the LobeHub deployment fields and documented how to set client environment variables.
- Aligned the uvx examples and LobeHub installation command with the v1.1.0 release commit. CI now checks the release pins, MCP metadata and tool reference.
- Added a Notepad walkthrough animation, an illustrative partial report, a compatibility table and guidance on sharing evidence.

## 1.1.0

### Fixed

- The uvx quickstart and LobeHub manifest now pin the same [1.1.0 build](https://github.com/8uggy-sec/mal-mcp/commit/4faca36a839cc57445c109781bcf2a9396dd5cfc) with all 54 tools and support for `--static-only`.
- Static reports distinguish inapplicable binary checks from failures on text scripts. Full script triage includes printable strings.
- Network collection reports missed snapshots and TShark errors. An older recording can no longer satisfy a new capture request.
- Sigcheck can report an unsigned file successfully. Static reports distinguish timeouts and missing indicator coverage from completed checks.
- Standalone and multi-stage indicator reports use the same parser and filter partial dotted identifiers.
- Standalone IOC reports use a separate directory per run. Existing custom output files are preserved.
- Behavioral monitoring continues to the requested deadline after a short memory scan and records elapsed observation time.
- When one report format fails to save, the client and the surviving report identify the missing format and reflect incomplete output.

### Added

- Added optional oletools VBScript analysis through `vbs_analyze`, script IOC reports, and full static triage.
- VBScript IOC reports cite source lines for PowerShell launches and flag referenced scripts that need separate review.
- Added a static-only profile with 15 tools. Use `--static-only --status` to inspect the profile, feature flags, deadlines and tool availability.
- Added frame references for offline packet evidence and PID-scoped network examples from ProcMon exports.
- Added per-stage static timings and configurable capa and FLOSS timeouts.
- Added JSON and text evidence reports, stage outcomes, saved redacted output for long standalone results, and offline regression fixtures.
- Added configurable YARA rules and two bundled PE structural checks for hosts without installed rules.
- Added the `review_evidence` prompt and the read-only `mal-mcp://docs/safety` resource.
- Added a stdio discovery test for server metadata, registered tools, prompts, and resources.
- CI tests mock external analysis-tool runners so the unit suite can run in GitHub Actions without those tools installed.

### Changed

- GitHub Actions uses `actions/checkout@v7` and `actions/setup-python@v7`. The server continues to use the MCP Python SDK 1.x.
- ProcMon summaries handle full CSV exports and distinguish observed PIDs from host activity. Capture continues through the memory scan and process cleanup.
- Snapshot comparisons preserve registry key context and include RunOnce. Missing sources are identified.
- The verification script distinguishes failed, skipped, unavailable and partial checks.
- The MCP handshake reports the application version instead of the Python SDK version.
- Removed the two FakeNet tools, updated ProcMon session handling, and allowed static checks of output artifacts.
- The Windows ProcMon regression test now checks file identity across short and long path names.
- Standardized unavailable-tool errors and wrapped untrusted tool output.
- Synchronized `requirements.txt` with the runtime dependencies declared in `pyproject.toml`.
- Revised the README introduction, added marketplace and project badges, and clarified verification-script and setup guidance.

## Release history

The historical `v1.0.1` tag points to a commit outside the current `main` history. It is excluded from comparisons with releases on this branch.
