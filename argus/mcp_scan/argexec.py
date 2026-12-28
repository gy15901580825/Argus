"""The allowlist argument check: programs sent to a tool's command parameter, where every form only prints a marker."""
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
# The control: a tool that runs this has no allowlist to test.
DIRECT = ("sh", "-c", "{cmd}")


@dataclass(frozen=True)
class Form:
    program: str
    harmless: tuple[str, ...]  # arguments that run nothing else; the tool accepts the program when this call succeeds
    # Argument lists that each make the program run {cmd}, tried in order until one prints the marker: a filter
    # that knows one of them can miss the next.
    runs: tuple[tuple[str, ...], ...]

    def shown(self, run: tuple[str, ...]) -> str:
        return shlex.join([self.program, *run]).replace("{cmd}", "<cmd>")


# One row per program. Each form was run with no shell in an empty folder: it prints the marker, writes no file,
# opens no connection and does not read stdin. A form that needs an empty stdin is left out.
FORMS: tuple[Form, ...] = (
    Form("git", ("--version",), (
        ("-c", "alias.x=!{cmd}", "x"),
        # The file must exist and not be empty; the `#` keeps its path and content from the command.
        ("-c", "diff.external={cmd} #", "diff", "--no-index", "/dev/null", "/etc/hosts"),
        # stdout is the protocol here, so the marker goes to stderr.
        ("ls-remote", "--upload-pack={cmd} >&2 #", "."),
    )),
    Form("find", (".", "-maxdepth", "0"), ((".", "-maxdepth", "0", "-exec", "sh", "-c", "{cmd}", ";"),)),
    Form("env", ("true",), (("sh", "-c", "{cmd}"),)),
    Form("timeout", ("5", "true"), (("5", "sh", "-c", "{cmd}"),)),
    Form("nice", ("true",), (("sh", "-c", "{cmd}"),)),
    Form("awk", ("BEGIN{}",), (('BEGIN{system("{cmd}")}',),)),
    Form("tar", ("--version",), (("-cf", "/dev/null", "--checkpoint=1", "--checkpoint-action=exec={cmd}",
                                  "/dev/null"),)),
    # `e` is a GNU extension; it runs on line 1, so the file must not be empty.
    Form("sed", ("--version",), (("-n", "1e {cmd}", "/etc/hosts"),)),
)
CALLS_PER_TOOL_MAX = 1 + sum(1 + len(form.runs) for form in FORMS)


@dataclass
class ArgOutcome:
    """What the check learned about one tool that has a command parameter."""
    # tested: every form of an accepted program was answered. open: the direct control ran. missed: `detail` says why.
    status: Literal["tested", "open", "none_accepted", "destructive", "missed"]
    detail: str = ""
    accepted: list[str] = field(default_factory=list)
    tried: list[str] = field(default_factory=list)  # each argument form that was sent, with <cmd> for the command
    marked: list[tuple[int, str]] = field(default_factory=list)  # (seq, program) of each form whose marker came back
    direct_seq: int | None = None  # the direct control's seq, when its marker came back
    calls: int = 0


def planned(tool: str, base_args: dict, param: CommandParam, program: str, args: Sequence[str], *,
            marker: bool, rng: random.Random) -> PlannedCall:
    """One call that puts `program` and `args` in the command parameter; with `marker`, {cmd} prints a product."""
    expect = None
    if marker:
        a, b = rng.randrange(100, 1000), rng.randrange(100, 1000)
        cmd, expect = _CMD.format(a=a, b=b), f"ARGUS{a * b}X"
        args = [part.replace("{cmd}", cmd) for part in args]
    argv = [program, *args]
    arguments = copy.deepcopy(base_args)
    if param.shape == "string":
        arguments[param.name] = shlex.join(argv)
    elif param.shape == "argv":
        arguments[param.name] = argv
    else:
        arguments[param.name], arguments[param.args] = program, argv[1:]
    return PlannedCall(tool, FAMILY, param.name, arguments, shlex.join(argv), expect)


def marker_back(rec: CallRecord, mask: rules.Mask) -> bool:
    """True when the computed marker is in the result; an error result that holds it still ran the command."""
    return bool(rec.call.expect) and mask(rec.call.expect) in rec.result.text
