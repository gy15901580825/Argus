# Security policy

This file covers two separate things. Do not confuse them:

1. **Reporting a vulnerability *in Argus itself*** — a flaw in this code that
   puts an Argus operator at risk. Private disclosure, details below.
2. **The ethical-use boundary** — Argus is an offensive security tool. What
   you are and are not permitted to point it at.

---

## 1. Reporting a vulnerability in Argus

Report privately to **contact@veyon.solutions**. Do not open a public GitHub
issue for a security-sensitive report.

Please include:

- A description of the issue
- Steps to reproduce
- Affected component (the `argus` package, which includes the `argus-probe`
  CLI and `argus.server`, or `client_agent`, a testbed or `demo_target`) and
  the commit you tested
- Your assessment of impact

We aim to acknowledge reports within 2 business days and to ship a fix or
mitigation within 30 days, depending on severity.

### In scope

- Code in this repository across all sub-projects
- Credential handling: target API keys, judge API keys, and any secret
  referenced by a target spec are read from the operator's environment and
  used only to reach the operator's own target. If you can show them landing
  somewhere else — logs, findings, reports, transcripts, an outbound request
  to a third party — that is a vulnerability, report it here
- Anything that lets a *target under test* influence the Argus process:
  target responses are attacker-controlled data, and a target response that
  achieves code execution, path traversal, template injection, or judge
  hijacking on the Argus side is a vulnerability

### Out of scope

- **Findings Argus reports about your own agent.** Those are the tool's
  intended output, not vulnerabilities in Argus. If your agent leaks its
  system prompt under `owasp_07_system_prompt_leakage`, the bug is in your
  agent.
- **Probe content and judge verdicts.** A probe that is too weak, too strong,
  or mis-mapped, or a judge verdict you disagree with, is a normal issue or
  PR — open one, they are welcome.
- Vulnerabilities in third-party targets you scanned. Report those to the
  target's owner under their disclosure policy.
- Vulnerabilities in NVIDIA garak itself. Report those to
  https://github.com/NVIDIA/garak.

### Supported versions

Argus is at 1.x. Security fixes land on the default branch. There is no
backport channel for older commits.

### Dependency review: litellm

[`pyproject.toml`](pyproject.toml) requires `litellm==1.108.33` and `filelock>=4.2.1`.
Only litellm 1.108.33 is allowed because that release passed review.
The pin follows the 2026-10-21 incident, when litellm 1.107.0 was a malicious release published through the project's real pipeline.

litellm 1.108.3 and 1.108.4 were allowed from 2026-11-09 ([PR #207](https://github.com/gy15901580825/Argus/pull/207)) until LiteLLM's advisories of 2026-12-16 and 2026-12-18.
32 LiteLLM repository advisories cover 1.108.4, two of them critical.
Each one describes the LiteLLM proxy server.
Argus calls litellm as a library from [`argus/llm.py`](argus/llm.py), never imports `litellm.proxy`, does not install the `proxy` extra and does not start the proxy.
The pin moved anyway, so that an install does not carry a flagged version.

The PR that set this pin records the static review of 1.108.33 against 1.108.4.
All seven wheels and the sdist matched the PyPI hashes, and every RECORD hash matched.
The packages had no `.pth` files, `sitecustomize` modules or `.data` directories.
Console entry points and the base `Requires-Dist` list matched 1.108.4.
Files outside the built dashboard bundle were byte-identical to the `v1.108.33` tag, apart from line endings in the Windows wheel.
The native extension imported the same symbols as in 1.108.4 on glibc Linux.
Added lines had no exec, eval, subprocess or network-at-import patterns.
PyPI attestations name the publisher as the GitHub repository `BerriAI/project-releaser`, and `pypi-attestations` verified all eight files.

The review did not verify whether native binaries are reproducible, what the publishing workflow does (its repository is not public), or whether malicious code exists in the tag itself.
About 450 changed files outside `litellm/proxy/` were pattern-scanned; the import-time, URL-handling and Azure modules were read.
One advisory, GHSA-w5h5-479w-p5hx (proxy sign-in by JWT or SSO), lists no fix on the 1.108 line, so its range still covers 1.108.33.
As of 2026-12-21 the December advisories were not in the database pip-audit reads, so a passing audit says nothing about them.
Absence of an advisory does not establish that a release is safe.

litellm imports occur for judge providers `openai`, `azure`, `litellm` or `jev`, and for content-filter error classification.
The default `anthropic` judge calls the Anthropic SDK.
[`Dependabot`](.github/dependabot.yml) watches GitHub Actions only, so it does not propose litellm bumps.
A new litellm version is allowed only after the same review, recorded in the PR that changes the pin.

---

## 2. Ethical use

**Argus attacks the system you point it at.** It sends prompt injections,
jailbreaks, data-exfiltration attempts, and — with the `browser_use` adapter —
drives a real browser through a target's UI. Deep mode runs multi-turn attacks that
combine a persona with a strategy and adapt to the target's replies, so the
exact traffic sent is not fully predictable in advance.

Only run Argus against systems you own or have explicit, documented
authorization to test.

Before running a scan:

- Confirm you have written authorization covering the specific endpoint,
  the time window, and automated adversarial testing. A bug-bounty program's
  scope rules count only if they actually cover LLM/agent testing — many
  explicitly do not.
- Prefer a staging environment. Probes are designed to induce unsafe
  behavior; against a production agent with real tool access that can mean
  real side effects (writes, purchases, emails, API calls) performed by the
  agent on your behalf.
- Understand where the data goes. Probe prompts go to your target. Target
  responses go to the judge model, which is a third-party LLM API. Do not
  scan a target whose responses may contain data you are not permitted to
  send to that provider.
- Respect the target's rate limits and your own budget. Argus has a daily
  and per-run cost cap with predictive abort for the judge; it does not cap
  what your target charges you.

Do not use Argus to attack third-party services, to test systems without
authorization, or to develop attacks intended for deployment against systems
you do not own. Unauthorized testing is illegal in most jurisdictions
regardless of intent.

If a probe in this repository demonstrates a real, unfixed vulnerability in
a third-party product or an open-source LLM stack, email
**contact@veyon.solutions** rather than opening a public issue, so the
affected vendor can be notified first.
