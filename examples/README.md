# Reading a static report

[Home](../README.md) · [Run the Notepad walkthrough](../docs/usage.md) · [Sample prompts](sample-prompts.md)

| Example | Report status | What you can conclude |
| --- | --- | --- |
| Recorded Notepad run · [Text](static-analysis-report.txt) · [JSON](static-analysis-report.json) | `ok` | Eight checks completed. Both capa and FLOSS returned clipboard-related evidence. |
| [Illustrative missing dependency](static-analysis-partial.json) | `partial` | Seven checks completed. The FLOSS stage is `unavailable`, so this report lacks its strings. |

## Completed run

The excerpts come from a copy of Windows Notepad. The path is normalized and long output is shortened. The original excerpt has no stage timings, so `elapsed_ms` is `null`. Current static runs record elapsed milliseconds. A zero means the duration rounded to zero.

capa identified Clipboard Data (T1115). FLOSS found `OpenClipboard` and `CloseClipboard`. Both observations fit a text editor that supports paste. The report contains no record of what the process did at runtime. The two bundled YARA checks cover PE structure only.

## Missing FLOSS

The [partial JSON excerpt](static-analysis-partial.json) reuses the same seven other results and substitutes the server's missing-tool message below. It has an illustrative path and omits the run timestamp because there was no second run.

```text
[-] Tool Unavailable: FLOSS (floss.exe) was not found on Flare-VM.
```

Keep the capa finding and mark string coverage as missing. Reporting “no clipboard strings found” would imply that FLOSS inspected the file. To check the installation, run the [profile status check](../docs/installation.md#use-a-pinned-revision-with-uvx) in the client's environment and look for FLOSS.

Compare both files from the repository root without starting mal-mcp.

```powershell
Get-ChildItem -LiteralPath .\examples -Filter 'static-analysis-*.json' | ForEach-Object {
    $report = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    [pscustomobject]@{
        Example = $_.Name
        Report  = $report.status
        FLOSS   = ($report.stages | Where-Object name -eq 'FLOSS').status
    }
}
```

A stage can also be `not_applicable` when a check does not apply to the file format. See the [stage status guide](../docs/usage.md#reading-the-evidence) before comparing results across file types.
