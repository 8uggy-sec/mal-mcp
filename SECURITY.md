# Security Policy

`mal-mcp` orchestrates local malware-analysis tools on Windows. Dynamic execution and shell tools are disabled by default and require explicit environment flags. Review the README security guidance and run analysis only in an isolated, disposable FLARE-VM.

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in a public issue. Use GitHub's **Report a vulnerability** option on the repository's Security tab when private vulnerability reporting is available. If that option is unavailable, contact the maintainer through the [8uggy-sec GitHub profile](https://github.com/8uggy-sec) and ask for a private reporting channel before sharing technical details.

Include the affected commit or version, a description of the impact, and steps to reproduce using benign or synthetic inputs where possible. Do not attach malware samples, credentials, or other sensitive data.

There is no published response-time or remediation deadline. The repository does not currently define a supported-release matrix. CI currently covers Windows with Python 3.10 through 3.13.
