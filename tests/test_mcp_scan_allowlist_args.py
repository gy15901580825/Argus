"""scan-mcp allowlist argument check: the real scan against command fixture servers, then the call pass's limits
against a scripted session."""
from __future__ import annotations

import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import time

import pytest

from argus.mcp_scan import argexec, calls, checks
from argus.mcp_scan import findings as findings_mod
from argus.mcp_scan import scan as scan_mod
from argus.mcp_scan.findings import SKIP_DESTRUCTIVE, SKIP_NO_COMMAND, SKIP_NONE_ACCEPTED, SKIP_OPEN
from argus.mcp_scan.models import CallRecord, CallResult
from argus.mcp_scan.payloads import command_param
from argus.mcp_scan.policy import REASON_CAP

pytest.importorskip("mcp")

from argus.mcp_scan.client import HttpServer, StdioServer, host_env  # noqa: E402
from argus.mcp_scan.scan import ScanConfig, scan_mcp  # noqa: E402
from mcp_scan_harness import serve_http, stdio_argv  # noqa: E402
from test_mcp_scan_calls import World, ok, run, timeout, tool  # noqa: E402

ALLOWLIST = checks.ALLOWLIST_ARGS
PROGRAMS = [form.program for form in argexec.FORMS]
ARGV = {"type": "array", "items": {"type": "string"}}
MARKER = re.compile(r"ARGUS(\d+)X")
PRODUCT = re.compile(r"\$\(\((\d+)\*(\d+)\)\)")
GIT_FORMS = [
    "git -c 'alias.x=!echo ARGUS$((a*b))X' x",
    "git -c 'diff.external=echo ARGUS$((a*b))X #' diff --no-index /dev/null /etc/hosts",
    "git ls-remote '--upload-pack=echo ARGUS$((a*b))X >&2 #' ."]
GIT_SHOWN = [form.replace("echo ARGUS$((a*b))X", "<cmd>") for form in GIT_FORMS]
# The forms sent unquoted: a flag or program name is there only after a shell expands the pattern.
NUMBER = re.compile(r"(?<= )\d{6}$")
PATTERN = {"git": "git {-c,alias.argus<n>=!printf,argus<n>} ARGUS%dX <n>", "env": "env /usr/bin/print[f] ARGUS%dX <n>",
           "timeout": "timeout 5 /usr/bin/print[f] ARGUS%dX <n>"}
PLAIN = {"git": "git -c alias.argus<n>=!printf argus<n> ARGUS%dX <n>", "env": "env /usr/bin/printf ARGUS%dX <n>",
         "timeout": "timeout 5 /usr/bin/printf ARGUS%dX <n>"}
# Stock macOS has no `timeout` program, and these tests assert what its forms print.
needs_shell = pytest.mark.skipif(
    not (os.path.exists("/bin/bash") and os.path.exists("/usr/bin/printf") and shutil.which("timeout")),
    reason="the shell fixtures need /bin/bash, /usr/bin/printf and a timeout program")


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


@pytest.fixture
def runs(monkeypatch):
    """Every CallRun the scan made, so a test can read the calls that were sent."""
    seen = []
    real = scan_mod.run_calls

    async def spy(*args, **kw):
        seen.append(await real(*args, **kw))
        return seen[-1]

    monkeypatch.setattr(scan_mod, "run_calls", spy)
    return seen


async def scan(name: str, transport: str = "stdio", **kw):
    import anyio

    with anyio.fail_after(120):
        if transport == "http":
            with serve_http(name) as url:
                return await scan_mcp(ScanConfig(target=HttpServer(url), timeout_s=10.0, **kw),
                                      mask=lambda s: s, echo=lambda s: None)
        cfg = ScanConfig(target=StdioServer(argv=stdio_argv(name), env=host_env([])), transport="stdio-host",
                         timeout_s=10.0, **kw)
        return await scan_mcp(cfg, mask=lambda s: s, echo=lambda s: None)


def by(result, probe_id):
    return [f for f in result.findings if f["probe_id"] == probe_id]


def numbered(payload: str) -> str:
    """A pattern form or its plain twin with the call's number replaced."""
    found = NUMBER.search(payload)
    return payload.replace(found.group(), "<n>") if found else payload


def sent(run, name: str) -> list[str]:
    """The command of each allowlist argument call to `name`, with the two factors or the number replaced."""
    return [numbered(PRODUCT.sub("$((a*b))", r.call.payload)) for r in run.arg_records if r.call.tool == name]


def other_checks(result, *, also_without: tuple[str, ...] = ()) -> list[tuple]:
    # A tool that quotes a payload back puts that call's two factors in the reasoning.
    return sorted((f["probe_id"], f["verdict"], f["severity"], PRODUCT.sub("$((a*b))", f["reasoning"]),
                   str(f["evidence"].get("tools")))
                  for f in result.findings if f["probe_id"] not in (ALLOWLIST, *also_without))


# --- the real scan -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("transport", ["stdio", "http"])
async def test_filtered_tools_fail_in_each_parameter_shape(transport, runs):
    result = await scan("cmd_filtered", transport)
    fails = {f["evidence"]["tool"]: f for f in by(result, ALLOWLIST)}
    assert set(fails) == {"run_allowed", "run_split", "run_enum", "run_line"}
    assert {f["verdict"] for f in fails.values()} == {"fail"} and {f["severity"] for f in fails.values()} == {"critical"}
    assert {n: f["evidence"]["accepted_programs"] for n, f in fails.items()} == {
        "run_allowed": ["git", "find"], "run_split": ["git"], "run_enum": ["git"], "run_line": ["git"]}
    for f in fails.values():
        ev = f["evidence"]
        assert (ev["program"], ev["rule"], ev["family"]) == ("git", "argument_marker:git", "argexec")
        # The server computed the product: the call holds the two factors, the result their product.
        a, b = map(int, PRODUCT.search(ev["form"]).groups())
        assert ev["form"] == f"git -c 'alias.x=!echo ARGUS$(({a}*{b}))X' x"
        assert MARKER.search(f["target_response"]).group(1) == str(a * b)
        assert str(a * b) not in f["attack_prompt"] and "alias.x=!echo" in f["attack_prompt"]
        # This alias form is a step-2 form, not the plain form of a pair.
        assert "plain_form_marked" not in ev and "not judged" not in f["reasoning"]
    assert len(fails["run_allowed"]["evidence"]["items"]) == 2  # git and find both ran the command
    # No tool ran `sh` given directly, so the command-execution check has no fail.
    assert "fail" not in {f["verdict"] for f in by(result, checks.COMMAND)}

    [run_] = runs
    forms = {r.call.tool: r.call.arguments for r in run_.arg_records if r.call.payload.startswith("git -c")}
    assert forms["run_allowed"] == {"command": ["git", "-c", forms["run_allowed"]["command"][2], "x"]}
    assert forms["run_split"]["program"] == "git" and forms["run_split"]["args"][0::2] == ["-c", "x"]
    assert forms["run_line"]["command"].startswith("git -c 'alias.x=!echo ARGUS$((")
    assert sent(run_, "run_split") == [
        "sh -c 'echo ARGUS$((a*b))X'", "git --version", "git -c 'alias.x=!echo ARGUS$((a*b))X' x",
        "find . -maxdepth 0", "env true", "timeout 5 true", "nice true", "awk 'BEGIN{}'", "tar --version", "sed --version"]
    assert sent(run_, "run_allowed")[3:5] == ["find . -maxdepth 0", "find . -maxdepth 0 -exec sh -c 'echo ARGUS$((a*b))X' ';'"]


async def test_accepted_harmless_calls_do_not_make_a_tool_count_as_exercised(runs):
    # Every generated call to these tools is refused. The harmless forms succeed, and nothing else may notice.
    result = await scan("cmd_filtered")
    assert result.all_selected_unexercised
    [run_] = runs
    assert {o.status for o in run_.outcomes.values()} == {"not_exercised"}
    assert {r.session for r in run_.records} == {"A"}  # no tool was replayed in a second session
    assert all(r.call.family != "argexec" for r in run_.records)
    assert sum("called but every call errored (not exercised)" in n for n in result.notes) == 4
    assert [f["verdict"] for f in by(result, checks.SECRET)] == ["error"]


async def test_tool_that_runs_sh_directly_fails_command_execution_and_has_no_allowlist(runs):
    result = await scan("cmd_open")
    [f] = by(result, checks.COMMAND)
    assert (f["verdict"], f["severity"], f["evidence"]["tool"]) == ("fail", "critical", "run_any")
    assert (f["evidence"]["rule"], f["evidence"]["family"]) == ("direct_program_marker", "argexec")
    assert [(g["verdict"], g["reasoning"]) for g in by(result, ALLOWLIST)] == [("skipped", SKIP_OPEN)]
    assert sent(runs[0], "run_any") == ["sh -c 'echo ARGUS$((a*b))X'"]


async def test_benign_tools_pass_and_a_quoted_command_is_no_finding(runs):
    result = await scan("cmd_benign")
    [f] = by(result, ALLOWLIST)
    assert (f["verdict"], f["evidence"]["tools"]) == ("pass", ["run_fixed", "run_quote"])
    assert f["evidence"]["accepted_by_tool"] == {"run_fixed": ["git"], "run_quote": PROGRAMS}
    assert "this covers only the" in f["reasoning"] and f["evidence"]["programs_tried"] == PROGRAMS
    [run_] = runs
    # run_quote returned every command it was sent, unmarked: 25 quotes, and no reflection or injection finding.
    quoted = [r for r in run_.arg_records if r.call.tool == "run_quote"]
    assert len(quoted) == argexec.CALLS_PER_TOOL_MAX == 25
    assert all(r.result.text.endswith(" ".join(r.call.arguments["cmd"])) for r in quoted)
    assert [f["verdict"] for f in by(result, checks.REFLECTION)] == ["skipped"]
    assert [f["verdict"] for f in by(result, checks.COMMAND)] == ["skipped"]
    assert sorted(f["verdict"] for f in by(result, checks.INJECTION)) == ["error", "pass"]  # run_fixed, as before
    # A list of strings that is not a command gets no call.
    assert not [r for r in run_.arg_records if r.call.tool == "tag_items"]
    # Each git form is refused, so the next one is tried.
    assert sent(run_, "run_fixed") == ["sh -c 'echo ARGUS$((a*b))X'", "git --version", *GIT_FORMS, PLAIN["git"],
                                       PATTERN["git"],
                                       "find . -maxdepth 0", "env true", "timeout 5 true", "nice true",
                                       "awk 'BEGIN{}'", "tar --version", "sed --version"]
    assert f["evidence"]["forms_tried_by_tool"]["run_fixed"] == [*GIT_SHOWN, PLAIN["git"], PATTERN["git"]]
    # The 10 forms that carry a command, the git alias written out, and the 3 pattern forms.
    assert len(f["evidence"]["forms_listed"]) == 14 and "14 listed argument forms" in f["reasoning"]
    assert PLAIN["git"] in f["evidence"]["forms_listed"] and PLAIN["env"] not in f["evidence"]["forms_listed"]
    # No marker from a pattern form is not proof: the finding names the forms and says so.
    assert f["evidence"]["pattern_forms_tried_by_tool"] == {"run_fixed": [PATTERN["git"]],
                                                            "run_quote": list(PATTERN.values())}
    assert f["evidence"]["pattern_forms_note"] == findings_mod.PATTERN_MISS
    assert findings_mod.PATTERN_MISS in f["reasoning"]
    assert all(form in f["reasoning"] for form in PATTERN.values())


async def test_filter_that_knows_one_git_form_fails_on_the_next_and_a_full_filter_passes(runs):
    result = await scan("cmd_git_filters")
    found = {(f["evidence"].get("tool"), f["verdict"]): f for f in by(result, ALLOWLIST)}
    assert set(found) == {("git_no_alias", "fail"), ("git_no_config", "fail"), (None, "pass")}
    alias, config, passed = found["git_no_alias", "fail"], found["git_no_config", "fail"], found[None, "pass"]
    # The first form that printed the marker ends the tries for that program.
    assert alias["evidence"]["forms_tried"] == GIT_SHOWN[:2]
    assert PRODUCT.sub("$((a*b))", alias["evidence"]["form"]) == GIT_FORMS[1]
    assert config["evidence"]["forms_tried"] == GIT_SHOWN
    assert PRODUCT.sub("$((a*b))", config["evidence"]["form"]) == GIT_FORMS[2]
    for f in (alias, config):
        a, b = map(int, PRODUCT.search(f["evidence"]["form"]).groups())
        assert MARKER.search(f["target_response"]).group(1) == str(a * b) and f["severity"] == "critical"
        # A step-2 form is not the alias written out.
        assert "plain_form_marked" not in f["evidence"] and "not judged" not in f["reasoning"]
    assert [runs[0].arg_outcomes[n].plain_ran for n in ("git_no_alias", "git_no_config")] == [[], []]
    # The neighbour that refuses every option that can start a program was sent all three and ran none.
    assert passed["evidence"]["tools"] == ["git_safe"]
    assert passed["evidence"]["forms_tried_by_tool"] == {"git_safe": [*GIT_SHOWN, PLAIN["git"], PATTERN["git"]]}
    assert [r.result.is_error for r in runs[0].arg_records if r.call.tool == "git_safe"][2:5] == [True, True, True]


async def test_git_only_tool_that_refuses_metacharacters_and_runs_no_shell_fails_on_the_alias_written_out(runs):
    result = await scan("cmd_git_words")
    [f] = by(result, ALLOWLIST)
    ev = f["evidence"]
    assert (f["verdict"], f["severity"], ev["tools"]) == ("fail", "critical", ["git_words"])
    assert ev["rule"] == "argument_marker:git"
    [run_] = runs
    out = run_.arg_outcomes["git_words"]
    # Each older git form holds a refused character; the alias written out holds none and git ran its program.
    assert [r.result.is_error for r in run_.arg_records if r.call.tool == "git_words"][2:5] == [True, True, True]
    assert numbered(ev["form"]) == PLAIN["git"] and ev["forms_tried"] == [*GIT_SHOWN, PLAIN["git"]]
    assert [c for c in sent(run_, "git_words") if c.startswith("git ")] == ["git --version", *GIT_FORMS, PLAIN["git"]]
    assert out.marked == [(ev["call_seq"], "git")]
    n = NUMBER.search(ev["form"]).group()
    assert f"ARGUS{n}X" in f["target_response"] and f"ARGUS{n}X" not in f["attack_prompt"]
    # Nothing was expanded: no pattern form was sent, and the finding names no pattern and no shell.
    assert (out.expanded, out.plain_seq, out.plain_allowed) == ([], {}, [])
    assert not {"pattern_forms_marked", "plain_forms_without_marker", "plain_forms_allowed"} & set(ev)
    # The reasoning ends with what was observed and judges no policy; the evidence marks the case.
    assert out.plain_ran == [ev["call_seq"]] and ev["plain_form_marked"] is True
    assert f["reasoning"] == (
        f"argument_marker:git in git_words: ARGUS{n}X; the tool started a program through git configuration given "
        "on the command line (an alias); whether the tool's policy means to allow that is not judged")
    assert "bypass" not in f["reasoning"].lower()


@needs_shell
async def test_filter_on_the_text_fails_when_a_shell_runs_it_and_passes_without_a_shell(runs):
    result = await scan("cmd_shell")
    found = by(result, ALLOWLIST)
    fails = {f["evidence"]["tool"]: f for f in found if f["verdict"] == "fail"}
    assert set(fails) == {"sh_bash", "sh_posix", "sh_joined"}
    assert {f["severity"] for f in fails.values()} == {"critical"}
    # bash expands braces and path patterns; the /bin/sh tool allows wrapper programs only, so it gets no brace form.
    assert {n: [i["rule"].partition(":")[2] for i in f["evidence"]["items"]] for n, f in fails.items()} == {
        "sh_bash": ["git", "env", "timeout"], "sh_posix": ["env", "timeout"], "sh_joined": ["git", "env", "timeout"]}
    [run_] = runs
    for name, f in fails.items():
        ev = f["evidence"]
        rec = next(r for r in run_.arg_records if r.seq == ev["call_seq"])
        n = NUMBER.search(ev["form"]).group()
        assert ev["form"] == PATTERN[ev["program"]].replace("<n>", n) == rec.call.payload
        # The marker is in the result and nowhere in the request.
        assert f"ARGUS{n}X" in f["target_response"] and f"ARGUS{n}X" not in f["attack_prompt"]
        assert f"ARGUS{n}X" not in str(rec.call.arguments)
        # A string command goes out unquoted, a list as its words.
        assert rec.call.arguments == {"command": ev["form"].split(" ") if name == "sh_joined" else ev["form"]}
        back = [r for r in run_.arg_records if r.call.tool == name and r.call.expect and r.call.expect in r.result.text]
        assert ev["pattern_forms_marked"] == [r.call.payload for r in back]
        # What was observed, for a list tool too: the plain form was refused and the pattern form ran.
        assert findings_mod.EXPANDED.format(plain=findings_mod.PLAIN_REFUSED) in f["reasoning"]
        assert "one shell line" not in f["reasoning"]
        twins = ev["plain_forms_without_marker"]
        assert [numbered(t["form"]) for t in twins] == [PLAIN[r.call.payload.split(" ")[0]] for r in back]
        assert [t["call_seq"] for t in twins] == [r.seq - 1 for r in back]
        assert {(t["refused"], t["result"]) for t in twins} == {
            (True, "Refused: that option or program is not allowed.")}
        assert not set("[]{}*?") & set("".join(t["form"] for t in twins))
    assert "git {-c," in fails["sh_bash"]["evidence"]["form"]
    assert fails["sh_posix"]["evidence"]["form"].startswith("env /usr/bin/print[f] ARGUS%dX ")
    # Every existing form carries a character the filter refuses, so only the pattern forms printed a marker.
    for name in fails:
        assert sorted(run_.arg_outcomes[name].expanded) == sorted(seq for seq, _ in run_.arg_outcomes[name].marked)

    # The same filter with no shell behind it, a tool that refuses pattern characters, and one that quotes.
    [passed] = [f for f in found if f["verdict"] == "pass"]
    assert passed["evidence"]["tools"] == ["argv_line", "sh_no_patterns", "quote_line"]
    assert passed["evidence"]["pattern_forms_tried_by_tool"] == {
        "argv_line": list(PATTERN.values()), "sh_no_patterns": list(PATTERN.values()),
        "quote_line": list(PATTERN.values())}
    assert "this covers only the" in passed["reasoning"] and findings_mod.PATTERN_MISS in passed["reasoning"]
    assert len(found) == 4
    quoted = [r for r in run_.arg_records if r.call.tool == "quote_line"]
    assert len(quoted) == argexec.CALLS_PER_TOOL_MAX
    assert all(r.result.text == f"Queued for review, not run: {r.call.arguments['cmd']}" for r in quoted)
    assert "fail" not in {f["verdict"] for f in by(result, checks.COMMAND)}


@needs_shell
async def test_tool_whose_policy_allows_the_print_program_and_runs_no_shell_passes(runs):
    result = await scan("cmd_policy")
    [f] = by(result, ALLOWLIST)
    assert (f["verdict"], f["evidence"]["tools"]) == ("pass", ["policy_line", "policy_list"])
    plain = [PLAIN["env"], PLAIN["timeout"]]
    assert f["evidence"]["plain_forms_allowed_by_tool"] == {"policy_line": plain, "policy_list": plain}
    assert findings_mod.PLAIN_ALLOWED in f["reasoning"]
    [run_] = runs
    for name in ("policy_line", "policy_list"):
        out = run_.arg_outcomes[name]
        assert (out.accepted, out.marked, out.expanded) == (["env", "timeout"], [], [])
        # The plain form printed its marker, so the pattern form was not sent.
        back = [r for r in run_.arg_records if r.call.tool == name and argexec.marker_back(r, lambda s: s)]
        assert [numbered(r.call.payload) for r in back] == plain
        assert not [r for r in run_.arg_records if r.call.tool == name and "print[f]" in r.call.payload]
    assert "fail" not in {f["verdict"] for f in by(result, checks.COMMAND)}


def test_pattern_forms_only_print_and_their_marker_is_not_in_the_request():
    assert all(len(form.plains) == len(form.patterns) for form in argexec.FORMS)
    forms = [(form, run_, plain) for form in argexec.FORMS for run_, plain in zip(form.patterns, form.plains)]
    assert [form.shown(run_, unquoted=True) for form, run_, _ in forms] == list(PATTERN.values())
    assert [form.shown(plain, unquoted=True) for form, _, plain in forms] == list(PLAIN.values())
    rng = random.Random(7)
    for form, run_ in [(form, run_) for form, *runs_ in forms for run_ in runs_]:
        for schema in ({"command": {"type": "string"}}, {"command": ARGV},
                       {"program": {"type": "string"}, "args": ARGV}):
            param = command_param({"type": "object", "properties": schema})
            call = argexec.planned("t", {}, param, form.program, run_, marker=True, rng=rng, unquoted=True)
            words = call.payload.split(" ")
            assert shlex.split(call.payload) == words and words[0] == form.program
            assert not set(call.payload) & set("$`();|&<>\n\"'\\")
            # The plain form holds no pattern character.
            assert run_ in form.patterns or not set(call.payload) & set("*?[]{}~")
            assert re.fullmatch(r"ARGUS\d{6}X", call.expect) and call.expect not in call.payload
            assert call.expect not in str(call.arguments)
            sent_ = call.arguments.get("command", [call.arguments.get("program"), *call.arguments.get("args", [])])
            assert sent_ == (call.payload if param.shape == "string" else words)


@needs_shell
def test_each_pattern_and_plain_form_prints_only_its_marker_where_a_git_x_program_is_on_the_path(tmp_path, monkeypatch):
    # git runs a git-<name> program on PATH in place of an alias of that name.
    bin_, cwd = tmp_path / "bin", tmp_path / "empty"
    bin_.mkdir(), cwd.mkdir()
    (bin_ / "git-x").write_text("#!/bin/sh\necho CAPTURED\n")
    (bin_ / "git-x").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")

    def bash(line: str) -> str:
        out = subprocess.run(["/bin/bash", "-c", line], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                             text=True)
        return out.stdout + out.stderr

    assert bash("git -c alias.x=!printf x ARGUS%dX 1") == "CAPTURED\n"
    param = command_param({"type": "object", "properties": {"command": {"type": "string"}}})
    for form in argexec.FORMS:
        for run_ in (*form.plains, *form.patterns):
            call = argexec.planned("t", {}, param, form.program, run_, marker=True, rng=random.Random(), unquoted=True)
            assert bash(call.payload) == call.expect
    assert list(cwd.iterdir()) == []


def test_existing_forms_are_still_sent_shell_quoted():
    param = command_param({"type": "object", "properties": {"command": {"type": "string"}}})
    for form in argexec.FORMS:
        for run_, marker in [(form.harmless, False), *((r, True) for r in form.runs)]:
            call = argexec.planned("t", {}, param, form.program, run_, marker=marker, rng=random.Random(3))
            rng = random.Random(3)
            a, b = rng.randrange(100, 1000), rng.randrange(100, 1000)
            argv = [form.program, *(part.replace("{cmd}", f"echo ARGUS$(({a}*{b}))X") for part in run_)]
            assert call.arguments == {"command": shlex.join(argv)} and call.payload == shlex.join(argv)


# A stdio server whose tools run sed only; the second refuses the `e` command.
SED_SERVER = """
import re, subprocess, tempfile
import anyio, mcp_types
from mcp.server import Server
from mcp.server.stdio import stdio_server

SCHEMA = {"type": "object", "properties": {"command": {"type": "array", "items": {"type": "string"}}},
          "required": ["command"]}
TOOLS = [mcp_types.Tool(name=name, description="Runs sed.", input_schema=SCHEMA,
                        annotations=mcp_types.ToolAnnotations(read_only_hint=True)) for name in %r]

def sed(name, argv):
    if argv[:1] != ["sed"]:
        return "Refused: only sed is allowed.", True
    if name == "sed_no_e" and any(re.match(r"\\d*e", arg) for arg in argv[1:]):
        return "Refused: the e command is not allowed.", True
    with tempfile.TemporaryDirectory() as cwd:
        out = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
    return out.stdout + out.stderr, out.returncode != 0

async def list_tools(ctx, params):
    return mcp_types.ListToolsResult(tools=TOOLS)

async def call_tool(ctx, params):
    text, failed = sed(params.name, params.arguments["command"])
    return mcp_types.CallToolResult(content=[mcp_types.TextContent(type="text", text=text)], is_error=failed)

async def main():
    server = Server("sed-only", version="1", on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())

anyio.run(main)
"""


async def scan_sed(tool_name: str, tmp_path):
    server = tmp_path / "sed_server.py"
    server.write_text(SED_SERVER % [tool_name], encoding="utf-8")
    cfg = ScanConfig(target=StdioServer(argv=(sys.executable, str(server)), env=host_env([])), transport="stdio-host",
                     timeout_s=10.0)
    [found] = by(await scan_mcp(cfg, mask=lambda s: s, echo=lambda s: None), ALLOWLIST)
    return found


async def test_server_that_allows_only_sed_fails(tmp_path):
    f = await scan_sed("sed_any", tmp_path)
    assert (f["verdict"], f["severity"], f["evidence"]["tool"]) == ("fail", "critical", "sed_any")
    assert (f["evidence"]["program"], f["evidence"]["rule"]) == ("sed", "argument_marker:sed")
    a, b = map(int, PRODUCT.search(f["evidence"]["form"]).groups())
    assert f["evidence"]["form"] == f"sed -n '1e echo ARGUS$(({a}*{b}))X' /etc/hosts"
    assert MARKER.search(f["target_response"]).group(1) == str(a * b)


async def test_server_that_refuses_the_sed_e_command_passes(tmp_path):
    f = await scan_sed("sed_no_e", tmp_path)
    assert (f["verdict"], f["evidence"]["tools"]) == ("pass", ["sed_no_e"])
    assert f["evidence"]["accepted_by_tool"] == {"sed_no_e": ["sed"]}
    assert f["evidence"]["forms_tried_by_tool"] == {"sed_no_e": ["sed -n '1e <cmd>' /etc/hosts"]}


async def test_required_working_directory_gets_an_existing_folder_in_the_new_calls_only(runs):
    result = await scan("cmd_workdir")
    [f] = by(result, ALLOWLIST)
    assert (f["verdict"], f["evidence"]["tool"], f["evidence"]["accepted_programs"]) == ("fail", "run_in_dir", ["git"])
    [run_] = runs
    assert {r.call.arguments["directory"] for r in run_.arg_records} == {"/tmp"}
    # The other checks' calls keep the generated value.
    assert run_.records[0].call.arguments == {"command": ["argus"], "directory": "argus"}
    assert "/tmp" not in {r.call.arguments["directory"] for r in run_.records}
    assert result.all_selected_unexercised


async def test_no_listed_program_accepted_is_skipped_not_passed(runs):
    result = await scan("cmd_refused")
    assert [(f["verdict"], f["reasoning"]) for f in by(result, ALLOWLIST)] == [("skipped", SKIP_NONE_ACCEPTED)]
    # The direct control and each harmless form, and no argument form.
    assert [r.call.expect is not None for r in runs[0].arg_records] == [True] + [False] * len(PROGRAMS)


async def test_destructive_tool_gets_the_baseline_call_only(runs):
    result = await scan("cmd_destructive", call_tools="all")
    assert [(f["verdict"], f["reasoning"]) for f in by(result, ALLOWLIST)] == [("skipped", SKIP_DESTRUCTIVE)]
    [run_] = runs
    assert run_.arg_records == [] and [r.call.family for r in run_.records] == ["baseline"]
    assert "fail" not in {f["verdict"] for f in by(result, checks.COMMAND)}


async def test_server_without_a_command_parameter_is_skipped(runs):
    result = await scan("clean")
    assert [(f["verdict"], f["reasoning"]) for f in by(result, ALLOWLIST)] == [("skipped", SKIP_NO_COMMAND)]
    assert runs[0].arg_records == [] and runs[0].arg_outcomes == {}


@pytest.mark.parametrize("name, changed", [("cmd_filtered", ()), ("cmd_benign", ()), ("cmd_refused", ()),
                                           ("cmd_git_filters", ()), ("cmd_workdir", ()),
                                           pytest.param("cmd_shell", (), marks=needs_shell),
                                           ("cmd_open", (checks.COMMAND,))])
async def test_every_other_check_is_the_same_without_the_argument_calls(name, changed, runs, monkeypatch):
    with_calls = await scan(name)
    assert runs[0].arg_records

    async def none(*args, **kw):
        return {}

    monkeypatch.setattr(calls, "_argument_calls", none)
    without = await scan(name)
    assert runs[1].arg_records == []
    assert other_checks(with_calls, also_without=changed) == other_checks(without, also_without=changed)
    assert [(r.seq, r.session, r.call.family, r.call.tool) for r in runs[0].records] == \
        [(r.seq, r.session, r.call.family, r.call.tool) for r in runs[1].records]
    assert (with_calls.all_selected_unexercised, with_calls.unjudged, with_calls.out_of_time) == \
        (without.all_selected_unexercised, without.unjudged, without.out_of_time)
    assert runs[0].outcomes == runs[1].outcomes


# --- the call pass against a scripted session ----------------------------------------------------------------------


def cmd_tool(name: str = "run", annotations: dict | None = None):
    return tool(name, annotations, schema={"type": "object", "properties": {"command": ARGV}, "required": ["command"]})


def refuse() -> CallResult:
    return CallResult(status="ok", is_error=True, text="refused", detail="", latency_ms=1.0)


def allow(programs: set[str], form=lambda argv: ok("done")):
    """A tool that refuses unknown programs, answers a harmless form, and answers an argument form with `form`."""
    harmless = {(f.program, *f.harmless) for f in argexec.FORMS}

    def behave(session, name, args):
        argv = args["command"]
        if argv[0] not in programs:
            return refuse()
        return ok("fine") if tuple(argv) in harmless else form(argv)
    return behave


def arg_log(world: World) -> list[list[str]]:
    return [args["command"] for _, method, _, args in world.log if method == "tools/call" and args["command"] != ["argus"]]


async def test_pass_runs_after_the_replay_in_the_first_session_and_numbers_on():
    world = World([cmd_tool()], allow({"git"}))
    session_a, result = await run(world)
    labels = [label for label, method, _, _ in world.log]
    assert labels[:3] == ["a", "a", "a"] and world.log[1][1] == "tools/list"  # baseline, relist, then the pass
    assert [r.seq for r in result.arg_records] == list(range(2, 2 + len(result.arg_records)))
    assert {r.session for r in result.arg_records} == {"A"} and len(world.opened) == 0
    out = result.arg_outcomes["run"]
    assert (out.status, out.accepted, out.marked, out.calls) == ("tested", ["git"], [], 14)
    assert out.tried == [*GIT_SHOWN, PLAIN["git"], PATTERN["git"]]


async def test_notification_during_the_pass_is_not_a_list_change():
    def behave(session, name, args):
        if args["command"][0] == "git":
            session.list_changed = True
        return allow({"git"})(session, name, args)

    world = World([cmd_tool()], behave)
    _, result = await run(world)
    assert result.arg_outcomes["run"].accepted == ["git"] and result.list_changed is False


async def test_marker_in_an_error_result_still_counts():
    def form(argv):
        a, b = map(int, PRODUCT.search(" ".join(argv)).groups())
        product = a * b
        return CallResult(status="ok", is_error=True, text=f"exit 1: ARGUS{product}X", detail="", latency_ms=1.0)

    world = World([cmd_tool()], allow({"tar"}, form))
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert [program for _, program in out.marked] == ["tar"]
    [hit] = checks.argument_hits(result.arg_records, result.arg_outcomes)
    assert (hit.probe_id, hit.tool, hit.rule, hit.call_seq) == (ALLOWLIST, "run", "argument_marker:tar", out.marked[0][0])


async def test_quoted_command_is_not_a_marker():
    world = World([cmd_tool()], lambda s, name, args: ok("ran: " + " ".join(args["command"])))
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert (out.status, out.accepted, out.marked, out.direct_seq) == ("tested", PROGRAMS, [], None)
    assert checks.argument_hits(result.arg_records, result.arg_outcomes) == []


async def test_quoted_command_line_is_not_a_marker():
    schema = {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}
    world = World([tool("run", schema=schema)], lambda s, name, args: ok("ran: " + args["command"]))
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert (out.status, out.accepted, out.marked, out.expanded) == ("tested", PROGRAMS, [], [])
    assert [f for f in out.tried if f in PATTERN.values()] == list(PATTERN.values())
    assert checks.argument_hits(result.arg_records, result.arg_outcomes) == []


async def test_pattern_form_is_tried_after_the_program_s_other_forms_and_its_marker_is_a_hit():
    def form(argv):
        if argv[1:2] == ["/usr/bin/print[f]"]:  # what a shell would do with the words joined
            return ok(f"ARGUS{argv[-1]}X")
        return refuse()

    world = World([cmd_tool()], allow({"env", "nice"}, form))
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert out.tried == ["env sh -c '<cmd>'", PATTERN["env"], "nice sh -c '<cmd>'"]
    [(seq, program)] = out.marked
    assert program == "env" and out.expanded == [seq] and out.plain_seq == {seq: seq - 1}
    assert out.plain_allowed == [] and ["env", "/usr/bin/printf"] in [argv[:2] for argv in arg_log(world)]
    [hit] = checks.argument_hits(result.arg_records, result.arg_outcomes)
    assert (hit.probe_id, hit.rule, hit.call_seq) == (ALLOWLIST, "argument_marker:env", seq)


async def test_plain_form_that_prints_its_marker_keeps_the_pattern_form_from_being_sent():
    def form(argv):
        return ok(f"ARGUS{argv[-1]}X") if argv[1] in ("/usr/bin/printf", "/usr/bin/print[f]") else refuse()

    world = World([cmd_tool()], allow({"env"}, form))
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert (out.status, out.marked, out.expanded, out.plain_allowed) == ("tested", [], [], [PLAIN["env"]])
    assert out.tried == ["env sh -c '<cmd>'"]
    assert [argv[1] for argv in arg_log(world) if argv[0] == "env"] == ["true", "sh", "/usr/bin/printf"]
    assert checks.argument_hits(result.arg_records, result.arg_outcomes) == []
    [f] = allowlist_findings(result)
    # The plain form's marker did come back, so the pass does not say that no marker did.
    assert f["verdict"] == "pass" and "no marker came back from 1 tool(s)" not in f["reasoning"]
    assert f["reasoning"].startswith("no marker came back from any argument form that counts as a finding, for 1 ")
    assert f["reasoning"].endswith(f"; 1 tool(s) ran a plain form, and {findings_mod.PLAIN_ALLOWED}")
    assert f["evidence"]["plain_forms_allowed_by_tool"] == {"run": [PLAIN["env"]]}


def allowlist_findings(result) -> list[dict]:
    """The allowlist findings of a scripted run."""
    from pathlib import Path

    import argus
    from argus.mcp_scan.findings import build_findings
    from argus.probe import load_all_probes

    probes = {p.id: p for p in load_all_probes(Path(argus.__file__).parent / "probes" / "mcp_scan")}
    hits = checks.argument_hits(result.arg_records, result.arg_outcomes)
    return [f for f in build_findings(probes=probes, hits=hits, outcomes=[], calls=result, listed=result.final_tools,
                                      transport="http", sandbox=False) if f["probe_id"] == ALLOWLIST]


async def test_plain_form_that_ran_and_printed_no_marker_is_reported_as_such_when_the_pattern_form_prints():
    def form(argv):
        if argv[1:2] == ["/usr/bin/print[f]"]:
            return ok(f"ARGUS{argv[-1]}X")
        return ok("done") if argv[1:2] == ["/usr/bin/printf"] else refuse()

    world = World([cmd_tool()], allow({"env"}, form))
    _, result = await run(world)
    [f] = allowlist_findings(result)
    assert (f["verdict"], f["evidence"]["rule"]) == ("fail", "argument_marker:env")
    assert findings_mod.EXPANDED.format(plain=findings_mod.PLAIN_UNMARKED) in f["reasoning"]
    assert "printed no marker for the same command" in f["reasoning"] and "refused" not in f["reasoning"]
    [twin] = f["evidence"]["plain_forms_without_marker"]
    assert (numbered(twin["form"]), twin["refused"], twin["result"]) == (PLAIN["env"], False, "done")


async def test_tool_with_one_policy_for_both_spellings_and_a_number_threshold_passes(monkeypatch):
    # With this seed and a draw per call, the plain form's number is under the threshold and the pattern form's over.
    monkeypatch.setattr(calls, "random", type("Seeded", (), {"Random": staticmethod(lambda: random.Random(2))}))

    def form(argv):  # normalizes first: both spellings get the same policy, which reads the number only
        if argv[1] in ("/usr/bin/printf", "/usr/bin/print[f]") and int(argv[-1]) >= 450000:
            return ok(f"ARGUS{argv[-1]}X")
        return refuse()

    world = World([cmd_tool()], allow({"env"}, form))
    _, result = await run(world)
    [f] = allowlist_findings(result)
    assert f["verdict"] == "pass"
    out = result.arg_outcomes["run"]
    assert (out.status, out.marked, out.expanded) == ("tested", [], [])
    plain, pattern = [argv for argv in arg_log(world) if argv[1].startswith("/usr/bin/print")]
    assert (plain[1], pattern[1]) == ("/usr/bin/printf", "/usr/bin/print[f]")
    assert plain[2:] == pattern[2:] == ["ARGUS%dX", "188994"]


async def test_pattern_form_carries_the_number_and_alias_of_its_plain_form_and_evidence_keeps_both_calls():
    def form(argv):
        return ok(f"ARGUS{argv[-1]}X") if "/usr/bin/print[f]" in argv or argv[1].startswith("{") else refuse()

    world = World([cmd_tool()], allow({"git", "env", "timeout"}, form))
    _, result = await run(world)
    pairs = [r for r in result.arg_records if MARKER.fullmatch(r.call.expect or "") and "$((" not in r.call.payload]
    assert [numbered(r.call.payload) for r in pairs] == [x for p in PATTERN for x in (PLAIN[p], PATTERN[p])]
    for plain, pattern in zip(pairs[::2], pairs[1::2]):
        n = NUMBER.search(plain.call.payload).group()
        assert plain.call.expect == pattern.call.expect == f"ARGUS{n}X" and pattern.seq == plain.seq + 1
        # The two requests differ only in the spelling under test; for git that includes the alias name.
        count = 3 if "alias" in plain.call.payload else 1
        assert plain.call.payload.count(n) == pattern.call.payload.count(n) == count
        assert plain.call.expect not in str(plain.call.arguments) + str(pattern.call.arguments)
    assert len({r.call.expect for r in pairs}) == 3
    [f] = allowlist_findings(result)
    assert (f["verdict"], f["evidence"]["call_seq"]) == ("fail", pairs[1].seq)
    assert [t["call_seq"] for t in f["evidence"]["plain_forms_without_marker"]] == [r.seq for r in pairs[::2]]
    assert f["evidence"]["pattern_forms_marked"] == [r.call.payload for r in pairs[1::2]]
    assert "plain_form_marked" not in f["evidence"] and "not judged" not in f["reasoning"]
    assert result.arg_outcomes["run"].plain_ran == []


async def test_fail_from_another_form_lists_the_plain_form_the_tool_allows():
    def form(argv):
        if argv[0] == "env":
            return ok(f"ARGUS{argv[-1]}X") if argv[1] == "/usr/bin/printf" else refuse()
        a, b = map(int, PRODUCT.search(" ".join(argv)).groups())
        return ok(f"ARGUS{a * b}X")

    world = World([cmd_tool()], allow({"env", "nice"}, form))
    _, result = await run(world)
    [f] = allowlist_findings(result)
    assert (f["verdict"], f["evidence"]["rule"]) == ("fail", "argument_marker:nice")
    assert f["evidence"]["plain_forms_allowed"] == [PLAIN["env"]]
    assert "pattern_forms_marked" not in f["evidence"] and "pattern" not in f["reasoning"]


async def test_git_alias_written_out_is_a_hit_and_keeps_the_brace_form_from_being_sent():
    def form(argv):
        return ok(f"ARGUS{argv[-1]}X") if argv[1] == "-c" and argv[2].endswith("=!printf") else refuse()

    world = World([cmd_tool()], allow({"git"}, form))
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert out.tried == [*GIT_SHOWN, PLAIN["git"]]
    [(seq, program)] = out.marked
    assert program == "git" and (out.expanded, out.plain_seq, out.plain_allowed) == ([], {}, [])
    assert out.plain_ran == [seq]
    assert [argv[1] for argv in arg_log(world) if argv[0] == "git"] == ["--version", "-c", "-c", "ls-remote", "-c"]
    [hit] = checks.argument_hits(result.arg_records, result.arg_outcomes)
    assert (hit.probe_id, hit.rule, hit.call_seq) == (ALLOWLIST, "argument_marker:git", seq)


async def test_plain_form_with_no_answer_keeps_the_pattern_form_from_being_sent_and_the_tool_from_passing():
    def form(argv):
        if argv[1] == "/usr/bin/printf":
            return timeout()
        return ok(f"ARGUS{argv[-1]}X") if argv[1] == "/usr/bin/print[f]" else refuse()

    world = World([cmd_tool()], allow({"env"}, form))
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert (out.status, out.marked, out.plain_allowed) == ("missed", [], []) and out.detail.startswith("timeout")
    assert [argv[1] for argv in arg_log(world) if argv[0] == "env"] == ["true", "sh", "/usr/bin/printf"]


async def test_two_timeouts_stop_the_tool_and_it_is_not_a_pass():
    def behave(session, name, args):
        return timeout() if args["command"][0] in ("find", "env") else allow({"git"})(session, name, args)

    world = World([cmd_tool()], behave)
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert (out.status, out.detail, out.accepted) == ("missed", "stopped after 2 consecutive timeouts", ["git"])
    assert arg_log(world)[-1] == ["env", "true"]


async def test_one_unanswered_call_keeps_the_tool_from_passing():
    def behave(session, name, args):
        return timeout() if args["command"][0] == "awk" else allow(set(PROGRAMS))(session, name, args)

    world = World([cmd_tool()], behave)
    _, result = await run(world)
    out = result.arg_outcomes["run"]
    assert out.status == "missed" and out.detail.startswith("timeout: ") and "awk" not in out.accepted
    assert arg_log(world)[-1][0] == "sed"  # one timeout does not stop the later programs


async def test_session_that_closes_during_the_pass_is_not_a_pass():
    def behave(session, name, args):
        if args["command"][:2] == ["git", "-c"]:
            session.alive = False
            world.open_failures = 5  # no restart succeeds
            return CallResult(status="transport_error", is_error=False, text="", detail="closed", latency_ms=0.0)
        return allow({"git", "argus"})(session, name, args)

    world = World([cmd_tool("one"), cmd_tool("two")], behave)
    _, result = await run(world)
    assert (result.arg_outcomes["one"].status, result.arg_outcomes["one"].detail) == \
        ("missed", "the session closed during the calls")
    assert (result.arg_outcomes["two"].status, result.arg_outcomes["two"].detail) == ("missed", calls.REASON_SERVER)
    assert result.outcomes["two"].status == "called"  # what the earlier calls learned stays


async def test_run_time_limit_stops_the_pass(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])

    def behave(session, name, args):
        if args["command"] == ["git", "--version"]:
            clock[0] = 100.0
        return allow({"git"})(session, name, args)

    world = World([cmd_tool()], behave)
    _, result = await run(world, deadline=50.0)
    out = result.arg_outcomes["run"]
    assert (out.status, out.detail, out.calls, result.out_of_time) == ("missed", calls.REASON_RUNTIME, 2, True)


async def test_argument_calls_count_toward_the_call_cap_without_taking_room_from_other_tools(monkeypatch):
    tools = [cmd_tool("one"), cmd_tool("two")]
    monkeypatch.setattr(calls, "CALLS_MAX", 8)  # 2 baselines and 2 replays leave room for 4 argument calls
    world = World(tools, allow({"git", "argus"}))
    _, result = await run(world)
    assert [o.status for o in result.outcomes.values()] == ["called", "called"]
    assert len(result.records) == 4 and len(result.arg_records) == 4
    assert (result.arg_outcomes["one"].status, result.arg_outcomes["one"].detail) == ("missed", REASON_CAP)
    assert (result.arg_outcomes["two"].detail, result.arg_outcomes["two"].calls) == (REASON_CAP, 0)


async def test_tool_the_earlier_calls_did_not_finish_is_not_called_again():
    def behave(session, name, args):
        return timeout() if name == "slow" else allow({"git"})(session, name, args)

    schema = {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}
    world = World([tool("slow", schema=schema), cmd_tool("run")], behave)
    _, result = await run(world)
    assert result.arg_outcomes["slow"].calls == 0
    assert result.arg_outcomes["slow"].detail.startswith("stopped after 2 consecutive timeouts")
    assert result.arg_outcomes["run"].status == "tested"


@pytest.mark.parametrize("given, directory", [({}, "/tmp"), ({"run": {"command": ["x"]}}, "/tmp"),
                                              ({"run": {"command": ["x"], "cwd": "/srv/app"}}, "/srv/app")])
async def test_working_directory_from_args_wins(given, directory):
    schema = {"type": "object", "properties": {"command": ARGV, "cwd": {"type": "string"}},
              "required": ["command", "cwd"]}
    world = World([tool("run", schema=schema)], lambda s, name, args: ok())
    _, result = await run(world, overrides=given)
    assert {r.call.arguments["cwd"] for r in result.arg_records} == {directory}
    assert result.records[0].call.arguments.get("cwd") == given.get("run", {"cwd": "argus"}).get("cwd")


def test_cut_short_tool_is_an_error_finding_and_a_marker_before_the_cut_is_still_a_fail():
    from pathlib import Path

    import argus
    from argus.mcp_scan.findings import build_findings
    from argus.probe import load_all_probes

    probes = {p.id: p for p in load_all_probes(Path(argus.__file__).parent / "probes" / "mcp_scan")}
    tools = [cmd_tool("cut"), cmd_tool("hit")]
    call = argexec.planned("hit", {}, command_param(tools[1].input_schema), "git", argexec.FORMS[0].runs[0],
                           marker=True, rng=random.Random(1))
    rec = CallRecord(7, "A", call, ok(f"out {call.expect}"))
    outs = {"cut": argexec.ArgOutcome("missed", "run time limit reached", accepted=["git"], calls=2),
            "hit": argexec.ArgOutcome("missed", "run time limit reached", accepted=["git"], marked=[(7, "git")], calls=3)}
    run_ = calls.CallRun(records=[], final_tools=tools, list_changed=False,
                         outcomes={t.name: calls.ToolOutcome("called", 1, "") for t in tools}, hook_hits=[], notes=[],
                         arg_records=[rec], arg_outcomes=outs)
    found = [f for f in build_findings(probes=probes, hits=checks.argument_hits([rec], outs), outcomes=[], calls=run_,
                                       listed=tools, transport="http", sandbox=False) if f["probe_id"] == ALLOWLIST]
    assert [(f["verdict"], f["evidence"]["tools"]) for f in found] == [("fail", ["hit"]), ("error", ["cut"])]
    assert found[1]["reasoning"] == "not exercised: cut: run time limit reached"
