# Test your AI agent

Argus by Veyon Solutions is a black-box red-team testing tool for AI agents.
It sends attacks through an agent's requests, content, and tools, then reports
which attacks got through. It's for teams shipping agents that call tools, browse
the web, or move money.

## Why Argus

- The tool calls the testbed records determine MCP verdicts, and recorded
  payments determine most payment verdicts.
- Our [published benchmark](judge-accuracy.md) covers 155 cases we wrote. In
  five runs on 2026-10-29, the default judge agreed with our labels 92.3% of
  the time (median) and raised no false alarms on the 63 cases labelled pass in
  each run. Run `argus-probe judge-check` to measure your own judge.
- Argus runs on your machine and ships 366 probes you can read under the
  Apache-2.0 license.
- In CI, use the GitHub Action or Docker image, send SARIF to GitHub Code
  Scanning, and export JUnit XML. Set a `fail-on` threshold and a per-run cost cap.

## Try the local demo

Install `argus-probe` with Python 3.11 or later and run the built-in demo.
It needs no API key or target of your own.

```bash
pip install argus-probe
argus-probe quickstart
```

The command writes `argus-quickstart.html` with findings from a deliberately
vulnerable MCP demo agent.

## Test your own agent

Use the [quickstart guide](onboarding/quickstart.md) for your first scan.
The [target spec cookbook](onboarding/target-spec-cookbook.md) covers endpoint
configuration. The [probe cheatsheet](onboarding/probe-id-cheatsheet.md) helps
you choose probes.

For a document extraction or summary API, use the
[document-injection guide](document-injection.md) to check facts with paired
attack and control documents.

## Add it to CI

Run `argus-probe init --workflow` to generate a GitHub Actions workflow.
Set up [GitHub Code Scanning and the failure threshold](ci.md).

## Read the results

The [CLI guide](cli.md) lists commands and exit codes.

Each finding in the [JSON report](run-json.md) has fields for the attack
prompt, the agent's reply, and the reasoning behind the verdict. It includes
tool calls, browser trap requests, or payments when the testbed records them.
Your SOC can use this evidence to confirm or dismiss a finding without
rerunning the scan.

Find the source and contribution instructions in the
[GitHub repository](https://github.com/gy15901580825/Argus), or visit
[Veyon Solutions](https://www.veyon.solutions).

## Run a hosted scan

The hosted service has 14 private probes on top of the open ones, plus run history and standards-mapped reports. Which probes run depends on the agent type and scan settings.
Visit [ATHelper](https://www.at-helper.com/?utm_source=argus_pages&utm_medium=docs_home).
