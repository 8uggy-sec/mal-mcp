# Security Policy

`mal-mcp` orchestrates local malware-analysis tools on Windows. Dynamic execution and shell tools are disabled by default and require explicit environment flags. Review the README security guidance and run analysis only in an isolated, disposable FLARE-VM.

## Reporting a vulnerability

[Report a vulnerability privately on GitHub](https://github.com/8uggy-sec/mal-mcp/security/advisories/new). Please keep suspected vulnerabilities out of public issues. If the form is unavailable, contact the maintainer through the [8uggy-sec GitHub profile](https://github.com/8uggy-sec) and ask for a private reporting channel before sharing technical details.

Include the affected commit or version, a description of the impact, and steps to reproduce using benign or synthetic inputs where possible. Do not attach malware samples, credentials, or other sensitive data.

There is no published response-time or remediation deadline. The repository does not currently define a supported-release matrix. CI currently covers Windows with Python 3.10 through 3.13.
