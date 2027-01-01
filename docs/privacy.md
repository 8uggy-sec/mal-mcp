# Where evidence goes

[Home](../README.md) · [Client settings](configuration.md) · [Report examples](../examples/README.md)

In the [static-only quickstart](../README.md#quickstart), the MCP client starts mal-mcp inside the Windows VM. They exchange requests and results over local standard input and output (stdio). The client controls which parts of the conversation and tool output reach a model.

```mermaid
flowchart TB
    subgraph vm["Windows FLARE-VM"]
        client["MCP client"] -->|stdio request| server["mal-mcp · static-only"]
        server -->|Allowed tool and path| checks["Python checks and local analyzers"]
        input["Input file"] -->|Read| checks
        checks -->|Findings| server
        server -->|Saved triage evidence| disk["report.txt and report.json"]
        server -->|Result or preview| client
    end
    client -.->|If configured| provider["Remote model provider"]
```

## Before connecting a client

- **Check where the model runs.** Review the client's tool approvals, logging, chat history, sync and provider retention settings. A client can forward a result before you see the answer. Asking it to omit names in the final response cannot prevent that transfer.
- **Match the case restrictions.** If evidence must stay in the lab, use an approved local configuration and verify network isolation before opening the case. Test with [a benign file](usage.md) first. The static profile does not configure the firewall or restrict the client's other integrations.
- **Separate setup from casework.** Git, pip and uv may need network access for installation or dependency resolution. Prepare the environment before handling restricted evidence. A pinned Git revision alone does not guarantee offline startup.

## What to review before sharing

| Location | Potentially sensitive content |
| --- | --- |
| Client transcript and tool previews | Usernames in paths, file hashes, strings, command lines, hostnames, IP addresses and internal URLs |
| [Output root](configuration.md#paths-and-feature-gates) | Longer stage output than the client preview, text and JSON reports, extracted files and other saved evidence |
| VM storage and snapshots | Source files, client logs, cached data and copies of previous runs |

For example, the Notepad walkthrough returns a file path and SHA-256. Even if you share no bytes of the executable, that hash can identify the file to someone with a matching copy.

The [report writer](../reporting.py) applies [pattern-based credential redaction](../security.py) to stage text. Review a separate copy manually for case identifiers, secrets and personal data. Preserve the original according to your evidence policy. Treat extracted text and links as untrusted data and ignore instructions inside them.

This diagram covers local static triage. The [full profile](tools.md) can expose host information and additional operations. Keep live analysis, shell access and external stage retrieval disabled for this workflow.
