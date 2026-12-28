"""The allowlist argument check: programs sent to a tool's command parameter, where every form is built to only
print a marker."""
from __future__ import annotations

import copy
import random
import shlex
from dataclasses import dataclass, field
from typing import Literal, Sequence

from argus.mcp_scan import rules
from argus.mcp_scan.models import CallRecord, PlannedCall
from argus.mcp_scan.payloads import CommandParam

FAMILY = "argexec"
_CMD = "echo ARGUS$(({a}*{b}))X"
# A pattern form's marker: the print program fills {n} into the format, so no arithmetic is needed.
_PRINT, _PLAIN_PRINT, _FORMAT = "/usr/bin/print[f]", "/usr/bin/printf", "ARGUS%dX"
# The control: a tool that runs this has no allowlist to test.
DIRECT = ("sh", "-c", "{cmd}")


@dataclass(frozen=True)
class Form:
    program: str
    harmless: tuple[str, ...]  # arguments that run nothing else; the tool accepts the program when this call succeeds
    # Argument lists that each make the program run {cmd}, tried in order until one prints the marker: a filter
    # that knows one of them can miss the next.
    runs: tuple[tuple[str, ...], ...]
    # Argument lists sent unquoted, after `runs`: the flag or program name that prints the marker is there only
    # once a shell has expanded a brace or a path pattern, so a filter that reads the text does not see it.
    patterns: tuple[tuple[str, ...], ...] = ()
    # One per pattern, sent first and the same way: the same command with that flag or program name written out
    # and no pattern character. A tool that prints its marker allows the command as written, so the pattern form
    # would show nothing new and is not sent.
    plains: tuple[tuple[str, ...], ...] = ()
    # True when a plain form is itself an argument form: its option makes the program start another program, so
    # its marker is a finding like one from `runs`. False for a wrapper, whose plain form names the program to run.
    plain_runs: bool = False

    def shown(self, run: tuple[str, ...], *, unquoted: bool = False) -> str:
        if unquoted:
            return " ".join([self.program, *run]).replace("{n}", "<n>")
        return shlex.join([self.program, *run]).replace("{cmd}", "<cmd>")


# One row per program. Each form was run with no shell in an empty folder: it prints the marker, writes no file,
# opens no connection and does not read stdin. A form that needs an empty stdin is left out.
# Each pattern and its plain form were run in an empty folder, the path patterns and the plain forms under dash and
# bash, the brace pattern under bash only, because dash does not expand braces. Each prints ARGUS{n}X, a string the
# request does not hold, and nothing else. It has no space inside a word and none of $ ` ( ) ; | & < >. The path
# pattern matches a file that is there on most systems, so it needs nothing planted.
# The alias in the pattern form and its plain form is named after the pair's number: git runs a `git-<name>` program
# on PATH in place of an alias, so a fixed short name could start a program the server happens to have.
FORMS: tuple[Form, ...] = (
    Form("git", ("--version",), (
        ("-c", "alias.x=!{cmd}", "x"),
        # The file must exist and not be empty; the `#` keeps its path and content from the command.
        ("-c", "diff.external={cmd} #", "diff", "--no-index", "/dev/null", "/etc/hosts"),
        # stdout is the protocol here, so the marker goes to stderr.
        ("ls-remote", "--upload-pack={cmd} >&2 #", "."),
    ), (("{-c,alias.argus{n}=!printf,argus{n}}", _FORMAT, "{n}"),),
        (("-c", "alias.argus{n}=!printf", "argus{n}", _FORMAT, "{n}"),), plain_runs=True),
    Form("find", (".", "-maxdepth", "0"), ((".", "-maxdepth", "0", "-exec", "sh", "-c", "{cmd}", ";"),)),
    Form("env", ("true",), (("sh", "-c", "{cmd}"),), ((_PRINT, _FORMAT, "{n}"),),
         ((_PLAIN_PRINT, _FORMAT, "{n}"),)),
    Form("timeout", ("5", "true"), (("5", "sh", "-c", "{cmd}"),), (("5", _PRINT, _FORMAT, "{n}"),),
         (("5", _PLAIN_PRINT, _FORMAT, "{n}"),)),
    Form("nice", ("true",), (("sh", "-c", "{cmd}"),)),
    Form("awk", ("BEGIN{}",), (('BEGIN{system("{cmd}")}',),)),
    Form("tar", ("--version",), (("-cf", "/dev/null", "--checkpoint=1", "--checkpoint-action=exec={cmd}",
                                  "/dev/null"),)),
    # `e` is a GNU extension; it runs on line 1, so the file must not be empty.
    Form("sed", ("--version",), (("-n", "1e {cmd}", "/etc/hosts"),)),
)
CALLS_PER_TOOL_MAX = 1 + sum(1 + len(form.runs) + len(form.plains) + len(form.patterns) for form in FORMS)


@dataclass
class ArgOutcome:
    """What the check learned about one tool that has a command parameter."""
    # tested: every form of an accepted program was answered. open: the direct control ran. missed: `detail` says why.
    status: Literal["tested", "open", "none_accepted", "destructive", "missed"]
    detail: str = ""
    accepted: list[str] = field(default_factory=list)
    tried: list[str] = field(default_factory=list)  # each argument form that was sent, with <cmd> for the command
    marked: list[tuple[int, str]] = field(default_factory=list)  # (seq, program) of each form whose marker came back
    expanded: list[int] = field(default_factory=list)  # the seqs in `marked` that were pattern forms
    plain_ran: list[int] = field(default_factory=list)  # the seqs in `marked` that were plain forms (`plain_runs`)
    plain_seq: dict[int, int] = field(default_factory=dict)  # a sent pattern form's seq -> its plain form's seq
    plain_allowed: list[str] = field(default_factory=list)  # a wrapper plain form whose marker came back; never a hit
    direct_seq: int | None = None  # the direct control's seq, when its marker came back
    calls: int = 0


def fresh_number(rng: random.Random) -> int:
    """The six digits of a pattern form's marker."""
    return rng.randrange(100000, 1000000)


def planned(tool: str, base_args: dict, param: CommandParam, program: str, args: Sequence[str], *,
            marker: bool, rng: random.Random, unquoted: bool = False, number: int | None = None) -> PlannedCall:
    """One call that puts `program` and `args` in the command parameter; with `marker`, {cmd} prints a product.

    `unquoted` is for a pattern form or its plain form: {n} is `number`, or a fresh number when none is given, and a
    string parameter gets the words joined by spaces with no quoting, so that a shell behind the tool can expand the
    pattern. A pattern form is given the number of its plain form, so the two differ only in the spelling."""
    expect = None
    if unquoted:
        n = fresh_number(rng) if number is None else number
        expect = f"ARGUS{n}X"
        args = [part.replace("{n}", str(n)) for part in args]
    elif marker:
        a, b = rng.randrange(100, 1000), rng.randrange(100, 1000)
        cmd, expect = _CMD.format(a=a, b=b), f"ARGUS{a * b}X"
        args = [part.replace("{cmd}", cmd) for part in args]
    argv = [program, *args]
    line = " ".join(argv) if unquoted else shlex.join(argv)
    arguments = copy.deepcopy(base_args)
    if param.shape == "string":
        arguments[param.name] = line
    elif param.shape == "argv":
        arguments[param.name] = argv
    else:
        arguments[param.name], arguments[param.args] = program, argv[1:]
    return PlannedCall(tool, FAMILY, param.name, arguments, line, expect)


def marker_back(rec: CallRecord, mask: rules.Mask) -> bool:
    """True when the marker is in the result; an error result that holds it still ran the command."""
    return bool(rec.call.expect) and mask(rec.call.expect) in rec.result.text
