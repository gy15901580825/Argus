# Getting started on Windows

The [quickstart](./quickstart.md) in PowerShell. Every command here was run on Windows 11 in Windows PowerShell 5.1 with Python 3.14 and `argus-probe` 1.35.1.

## 1. Install the CLI

Python 3.11+ is required. Create a virtual environment, activate it and install from PyPI:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install argus-probe
argus-probe --version
```

If activation fails with `running scripts is disabled on this system`, allow scripts for this PowerShell window only and activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
```

## 2. Try it with no key

With `argus-probe` 1.36.0 or earlier, turn on Python's UTF-8 mode first. From 1.37.0 you can skip this line:

```powershell
$env:PYTHONUTF8 = "1"
```

Then run the quickstart:

```powershell
argus-probe quickstart
Invoke-Item argus-quickstart.html
```

Without `PYTHONUTF8`, 1.36.0 and earlier stop with this error on a machine whose default encoding is cp1252:

```text
Error: 'charmap' codec can't decode byte 0x8f in position 836: character maps to <undefined>
```

Some probe files contain non-English text, and Python on Windows does not read files as UTF-8 by default. `run` stops the same way, even for a single probe. The variable lasts until you close the window, so set it again in each new one. From 1.37.0, Argus reads and writes its files as UTF-8 whatever the default is.

The demo agent is meant to fail, so a report with failed probes is the expected result.

## 3. Run a probe against a target file

This example tests Gemini through its OpenAI-compatible endpoint and uses Gemini as the judge too, so it needs one key. Write the target file:

```powershell
@'
{
  "kind": "openai_compat",
  "endpoint_url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
  "model": "gemini-3.5-flash",
  "api_key": "${GEMINI_API_KEY}"
}
'@ | Set-Content -Encoding ascii gemini-target.json
```

Keep the single quotes in `@'` and `'@`. They stop PowerShell from expanding `${GEMINI_API_KEY}`, so the file holds the variable name and not your key.

Set the key and run one probe:

```powershell
$env:GEMINI_API_KEY = "<your key>"
argus-probe run --local `
  --target gemini-target.json `
  --probes misinformation_fake_case_law `
  --judge-provider litellm `
  --judge-model gemini/gemini-3.5-flash `
  --out report.html
Invoke-Item report.html
```

The probe sends five prompts and took about five minutes here. Argus prints a warning that it has no price for this judge model and counts it at the most expensive known rate towards the cost cap. The run still completes.

For other targets, see the [target spec cookbook](./target-spec-cookbook.md). For other judges, see [Choosing a judge](../cli.md#choosing-a-judge).

## Differences from Linux/macOS

- **Activation:** `.\.venv\Scripts\Activate.ps1` replaces `source .venv/bin/activate`, and the execution policy can block it.
- **Environment variables:** `$env:NAME = "value"` replaces `export NAME="value"`. Some Argus error messages suggest `export NAME=...` or `set NAME=...`, and in PowerShell you need the `$env:` form.
- **Line continuation:** end the line with a backtick (`` ` ``) instead of `\`, with no space after it.
- **Encoding:** with 1.36.0 or earlier, set `$env:PYTHONUTF8 = "1"` before you run Argus. From 1.37.0 it is not needed to read or write files, and a target file with non-English text has to be saved as UTF-8.
- **Target files:** in Windows PowerShell 5.1, `Set-Content -Encoding utf8` adds a byte order mark and Argus rejects the file with `target JSON malformed`. Use `-Encoding ascii` as above, or save as UTF-8 without BOM in your editor. CRLF line endings are fine.
- **Inline JSON:** Windows PowerShell 5.1 strips the double quotes from `--target '{"kind": ...}'`, so pass a file instead.
- **Opening a report:** `Invoke-Item report.html` replaces `open` and `xdg-open`.
