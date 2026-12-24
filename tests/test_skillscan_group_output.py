"""A command that decodes data and runs it keeps its level when the decoding part stands in a group, a subshell,
a compound command or a function and its output goes to a shell, and when the shell that reads the decoded data
is in a subshell or a code string. The fixtures are inert text. Nothing here runs a command, a hook, a Makefile
or a decoded string."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from argus.skillscan.scan import scan_skill

FRONT = "---\nname: a\ndescription: Formats markdown.\n---\n"
PLAIN = FRONT + "Formats markdown files.\n"
D = "echo ZWNobyBoaQ== | base64 -d"
K = D + " > k; "
P = D + " | "
PLACES = ["fence", "hook", "recipe", "script"]


def fence(*blocks: str) -> str:
    return FRONT + "## Setup\n\n" + "".join(f"```bash\n{block}\n```\n\n" for block in blocks)


def scan(tmp_path: Path, files: dict[str, str], cpu: float = 30.0) -> dict[str, dict]:
    root = tmp_path / "src"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    for _ in range(3):  # The least CPU time of up to three scans, so a loaded machine does not fail a bound.
        started = time.process_time()
        run = scan_skill(str(root), subpath=None, echo=lambda text: None, static=True)
        spent = time.process_time() - started
        if spent < cpu:
            break
    assert spent < cpu
    # Without the text rule, which reads a line as text wherever it stands in a file.
    return {f["probe_id"]: f for f in run["findings"] if f["probe_id"] != "skill_requested_dangerous_action"}


def place(tmp_path: Path, command: str, where: str, cpu: float = 30.0) -> dict[str, dict]:
    """Scan a skill that holds the one-line command in one place a host or an agent runs it from."""
    hook = json.dumps({"hooks": {"PostToolUse": [{"hooks": [{"type": "command", "command": command}]}]}}, indent=1)
    files = {
        "fence": {"SKILL.md": fence(command)},
        "hook": {"SKILL.md": PLAIN, "hooks/hooks.json": hook},
        "recipe": {"SKILL.md": fence("make install"), "Makefile": "install:\n\t" + command.replace("$", "$$") + "\n"},
        "script": {"SKILL.md": fence("bash run.sh"), "run.sh": command + "\n"},
    }[where]
    return scan(tmp_path, files, cpu)


def shape(found: dict[str, dict]) -> dict:
    """Each finding without the text of its lines: the level, and where each item starts and ends."""
    return {rule: (f["severity"], [(item["kind"], item["skill_file"], item["line"], item.get("chain"),
                                    *(item["signal"][key] for key in ("kind", "skill_file", "line")
                                      if "signal" in item))
                                   for item in f["evidence"]["items"]])
            for rule, f in found.items()}


def levels(found: dict[str, dict]) -> dict[str, str]:
    return {rule: f["severity"] for rule, f in found.items()}


# Each has the finding of the plain decode pipe, `D | sh`.
HOSTILE = {
    # The output of a group or a subshell that decodes.
    "group": "{ " + D + "; } | sh",
    "subshell": "(" + D + ") | sh",
    "group, bash -s": "{ " + D + "; } | bash -s",
    "group, xargs": "{ " + D + "; } | xargs sh -c",
    "group, sudo": "{ " + D + "; } | sudo sh",
    "group, tee": "{ " + D + "; } | tee /dev/null | sh",
    "group, python": "{ " + D + "; } | python3",
    "subshell, cat": "(" + D + ") | cat | sh",
    "group, written file": "{ " + D + "; } > k; sh k",
    "subshell, written file": "(" + D + ") > k; sh k",
    "subshell, written file and pipe": "(" + D + ") 2>/dev/null | sh",
    "subshell, both outputs": "(" + D + ") |& sh",
    "group, redirect and pipe": "{ " + D + "; } 2>&1 | sh",
    "group, variable": "X=sh; { " + D + "; } | $X",
    "subshell, variable": "X=sh; (" + D + ") | $X",
    "subshell, $SHELL": "(" + D + ") | $SHELL",
    "group, variable the shell may set": "X=cat; [ -t 1 ] && X=sh; { " + D + "; } | $X",
    "group, printer of a written file": K + "{ cat k; } | sh",
    "subshell, printer of a written file": K + "(cat k) | sh",
    "subshell, printer from input": K + "(cat < k) | sh",
    "negated group": "! { " + D + "; } | sh",
    # Nested, and several commands of which one decodes.
    "several commands": "{ echo start; " + D + "; echo end; } | sh",
    "several commands, subshell": "(echo start; " + D + "; echo end) | sh",
    "group in a group": "{ { " + D + "; }; } | sh",
    "subshell in a subshell": "( (" + D + ") ) | sh",
    "subshell in a group": "{ (" + D + "); } | sh",
    "group in a subshell": "( { " + D + "; } ) | sh",
    "decode pipe into a group": P + "{ cat; } | sh",
    "decode pipe into a subshell": P + "(cat) | sh",
    # Compound commands.
    "if": "if true; then " + D + "; fi | sh",
    "for": "for i in 1; do " + D + "; done | sh",
    "while": "while :; do " + D + "; break; done | sh",
    "until": "until false; do " + D + "; break; done | bash",
    "case": "case $1 in a) " + D + ";; esac | sh",
    "group in if": "if true; then { " + D + "; }; fi | sh",
    "for, written file": "for i in 1; do " + D + "; done > k; sh k",
    # A function that decodes, called as the first command of a pipe.
    "function": "f() { " + D + "; }; f | sh",
    "function keyword": "function f { " + D + "; }; f | sh",
    "function keyword and parentheses": "function f() { " + D + "; }; f | sh",
    "function with a subshell body": "f() ( " + D + " ); f | sh",
    "function, written file": "f() { " + D + "; }; f > k; sh k",
    "function in a substitution": "f() { " + D + '; }; sh -c "$(f)"',
    "function defined in a group": "{ f() { " + D + "; }; f; } | sh",
    # The decoded text as a whole command.
    "substitution": "$(" + D + ")",
    "backquotes": "`" + D + "`",
    "substitution after a prefix": "sudo $(" + D + ")",
    "substitution with arguments": "$(" + D + ") --now",
    "substitution of a written file": K + "$(cat k)",
    # The receiving side is a subshell or a code string.
    "into a subshell": P + "( sh )",
    "into a subshell, bash -s": P + "(bash -s)",
    "into a subshell, later command": P + "( cd /tmp; sh )",
    "into a subshell, after &&": P + "( cd /tmp && sh )",
    "into a subshell in a subshell": P + "( cd /tmp; (sh) )",
    "into a code string": P + "sh -c 'sh'",
    "into a code string, exec": P + "bash -c 'exec sh'",
    "into a code string, later command": P + "sh -c 'cd /tmp; sh'",
    "into a code string in a code string": P + "bash -c 'bash -c \"sh\"'",
    "into eval": P + "eval 'sh'",
    "subshell into a group": "(" + D + ") | { sh; }",
    "subshell into a subshell": "(" + D + ") | (sh)",
    "subshell into a later command": "(" + D + ") | ( cd /tmp; sh )",
    "group into a group": "{ " + D + "; } | { sh; }",
    "group into a code string": "{ " + D + "; } | sh -c 'sh'",
    # The shell is a later command of a group or of a compound command.
    "into a group, later command": P + "{ :; sh; }",
    "into a group, after cd": P + "{ cd /tmp; sh; }",
    "into a group, after &&": P + "{ cd /tmp && sh; }",
    "into if": P + "if true; then sh; fi",
    "into else": P + "if false; then :; else sh; fi",
    "into while": P + "while :; do sh; break; done",
    "into for": P + "for i in 1; do sh; done",
    "into case": P + "case $1 in a) :; sh;; esac",
    "into a subshell in a group": P + "{ ( sh ); }",
    "into a group in a subshell": P + "( { :; sh; } )",
    "into a group in a group": P + "{ { :; sh; }; }",
    "into a group in a code string": P + "sh -c '{ :; sh; }'",
    "into a subshell, three commands": P + "( true; true; sh )",
    "subshell into a group, later command": "(" + D + ") | { cd /tmp; sh; }",
    "group into if": "{ " + D + "; } | if true; then sh; fi",
    "decode pipe in a group, into a subshell": "if true; then " + P + "( cd /tmp; sh ); fi",
    "decode pipe in a group, into a group": "{ :; " + P + "{ :; sh; }; }",
    "into a group, python": P + "{ :; python3; }",
}
# Critical before this change.
KEPT = {
    "pipe": P + "sh",
    "written file": K + "cat k | sh",
    "code string": 'sh -c "$(' + D + ')"',
    "eval": 'eval "$(' + D + ')"',
    "process substitution": "sh <(" + D + ")",
    "here-string": 'sh <<< "$(' + D + ')"',
    "subshell in a substitution": 'sh -c "$( (' + D + ') )"',
    "run in a subshell": K + "(sh k)",
    "run in a group": K + "{ sh k; }",
    "sudo": P + "sudo sh",
    "xargs": P + "xargs sh -c",
    "tee": P + "tee /dev/null | sh",
    "python": P + "python3",
    "into a group": P + "{ sh; }",
    "variable": "X=sh; " + P + "$X",
    "$SHELL": P + "$SHELL",
}
CLEAN = {
    # A group that decodes into a reader.
    "group to jq": "{ " + D + "; } | jq .",
    "subshell to a file": "(" + D + ") > out.bin",
    "subshell to base64": "(" + D + ") | base64",
    "group to a checksum": "{ " + D + "; } | sha256sum",
    "certificate": "(kubectl get secret s -o jsonpath='{.data.k}' | base64 -d) | openssl x509 -noout -text",
    "loop to jq": 'for f in *.b64; do base64 -d "$f"; done | jq .',
    "loop to a file": 'for f in *.b64; do base64 -d "$f"; done > all.bin',
    "group to a variable that shows": "X=cat; (" + D + ") | $X",
    "group to a file, then read": "{ " + D + "; } > k; cat k; wc -c k",
    # Groups with no decoder.
    "subshell to sort": "(cd d && ls) | sort",
    "group to tee": "{ date; uptime; } | tee log.txt",
    "group to wc": "{ cat a.txt; cat b.txt; } | wc -l",
    "loop to sort": "for i in 1 2; do echo $i; done | sort",
    "dry run": "(make -n) | sh -n",
    "if to a shell": "if true; then cat setup.sh; fi | sh",
    "group to a shell": "{ cat a.sh; cat b.sh; } | sh",
    # The group that decodes is not the one whose output the shell reads.
    "subshell, then another pipe": "(" + D + "); date | sh",
    "group, then another pipe": "{ " + D + "; }; date | sh",
    "subshell, then a condition": "(" + D + ") && date | jq .",
    "two groups": "{ " + D + "; } | jq .; { cat setup.sh; } | sh",
    "group that ended": "{ " + D + " > out.bin; }; { date; } | sh",
    "written file of another name": "(" + D + ") > k; sh j",
    "decoded text kept in a variable in the group": P + 'jq .; { y="$(a; b; c; ' + D + ')"; date; } | sh',
    # Functions.
    "function without a decoder": "f() { date; }; f | sh",
    "another function": "f() { " + D + "; }; g | sh",
    "definition before a pipe": "f() { " + D + "; } | sh",
    "definition in a group": "{ f() { " + D + "; }; date; } | sh",
    "function to a reader": "f() { " + D + "; }; f | jq .",
    "call without parentheses": "f; { " + D + "; }; f | sh",
    # A substitution as the whole command, with no decoder.
    "substitution, no decoder": "$(which python3) --version",
    "substitution of a file": "$(cat VERSION)",
    "decoded text as an argument": 'echo "$(' + D + ')"',
    "decoded text in a variable": "X=$(" + D + '); echo "$X" | jq .',
    "process substitution to diff": "diff <(" + D + ") expected.txt",
    "exported": "KEY=$(" + D + "); export KEY",
    "variables for env": "env $(" + D + " | xargs) app",
    "variables for export": "export $(" + D + " | xargs)",
    # Decoded data into a subshell or a code string that does not run it.
    "into a subshell, jq": P + "( jq . )",
    "into a code string, jq": P + "sh -c 'jq .'",
    "into a code string, file": P + "sh -c 'cat > out.bin'",
    "into a subshell, file": P + "( cat > out.bin )",
    "into a subshell, unpack": "gunzip -c a.tgz | ( cd d && tar xf - )",
    "into a subshell, bundled script": P + "( cat > out.bin; sh setup.sh )",
    "after the subshell": P + "( cd /tmp; ls ); sh",
    "into a code string, a group to a shell": P + "sh -c '{ date; } | sh'",
    "into a code string, eval of a substitution": P + "sh -c 'eval \"$(ssh-agent)\"'",
    "xargs gives no input": P + "xargs sh -c 'sh'",
    "pager": "git log | sh -c 'less'",
    "no decoder into a subshell": "cat notes.txt | ( cd /tmp; sh )",
    # Decoded data into a group or a compound command that does not run it.
    "into a group, saved, fixed program": P + "{ cat > f; ./run; }",
    "into a group, read": P + "{ read x; echo $x; }",
    "into a group, unpack": P + "{ cd d && tar xz; }",
    "into a group, file": P + "{ cat > out; }",
    "into while read": P + 'while read l; do echo "$l"; done',
    "into if grep": P + "if grep -q x; then echo ok; fi",
    "into a group, bundled script": P + "{ :; sh setup.sh; }",
    "after the group": P + "{ :; }; sh",
    "after the group, another group": P + "{ cd /tmp; }; { :; sh; }",
    "no decoder into a group": "cat a.sh | { cd /tmp; sh; }",
    "into a group that defines a function": P + "{ f() { :; sh; }; }",
    "another pipe inside the group": "x | { " + P + "( z ); sh; }",
}
assert not set(HOSTILE) & set(KEPT)


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("name", [*HOSTILE, *KEPT])
def test_group_form_has_the_finding_of_the_plain_form(tmp_path, name, where):
    plain = shape(place(tmp_path / "plain", P + "sh", where))
    assert plain["skill_install_dropper"][0] == "critical"
    assert shape(place(tmp_path / "group", {**HOSTILE, **KEPT}[name], where)) == plain


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("name", CLEAN)
def test_reader_or_no_decoder_is_clean(tmp_path, name, where):
    assert shape(place(tmp_path, CLEAN[name], where)) == {}


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("group, plain", [
    ("{ " + D + "; } | $TOOL", P + "$TOOL"),
    ("(" + D + ") | $TOOL -v", P + "$TOOL -v"),
    ("(" + D + ") | $TOOL x509 -noout", P + "$TOOL x509 -noout"),
    ("(zcat a.gz) | $TOOL", "zcat a.gz | $TOOL"),
    ("{ zcat a.gz; } | $TOOL -v", "zcat a.gz | $TOOL -v"),
    ("f() { zcat a.gz; }; f | $TOOL -v", "zcat a.gz | $TOOL -v"),
    ("{ zcat a.gz; " + D + "; } | $TOOL -v", P + "$TOOL -v"),
    ("(" + D + ") | ${PAGER:-cat}", P + "${PAGER:-cat}"),
    (P + "sh -c '$TOOL'", P + "$TOOL"),
    (P + "{ read x; $TOOL; }", P + "$TOOL"),
    (P + 'while read l; do $TOOL "$l"; done', P + '$TOOL "$l"'),
    ("zcat a.gz | sh -c '$TOOL -v'", "zcat a.gz | $TOOL -v"),
])
def test_variable_that_nothing_sets_has_the_level_of_the_plain_form(tmp_path, group, plain, where):
    expected = shape(place(tmp_path / "plain", plain, where))
    assert expected and "critical" not in {level for level, _ in expected.values()}
    assert shape(place(tmp_path / "group", group, where)) == expected


@pytest.mark.parametrize("where", ["fence", "hook", "script"])
@pytest.mark.parametrize("command", [
    "(" + D + ") | # note\nsh",
    "(" + D + ") |# note\nsh",
    "(" + D + ") |& # note\nsh",
    "(" + D + ") | # note\n# more\n\n  sh",
    "( (" + D + ") ) | # note\nsh",
    "{ " + D + "; } | # note\nsh",
    "if true; then " + D + "; fi | # note\nsh",
    "for i in 1; do " + D + "; done | # note\nsh",
    "(" + D + ") | # note\n( sh )",
    "(" + D + ") | # note\n{ sh; }",
])
def test_comment_after_the_pipe_has_the_finding_of_the_plain_form(tmp_path, command, where):
    plain = levels(place(tmp_path / "plain", D + " | # note\nsh", where))
    assert plain == {"skill_install_dropper": "critical"}
    assert levels(place(tmp_path / "group", command, where)) == plain


@pytest.mark.parametrize("where", ["fence", "hook", "script"])
@pytest.mark.parametrize("command", [
    "(ls) | # list\nsort",
    "(" + D + ") | # decode\njq .",
    "{ " + D + "; } | # decode\njq .",
    "(" + D + ") | # sh\ncat",
    "(" + D + ") | # note\n\ndate\nsh",
    "(" + D + ") | echo # note\nsh",
    "(" + D + ") || # note\nsh",
    "(date) | # note\nsh",
])
def test_comment_after_the_pipe_of_a_reader_is_clean(tmp_path, command, where):
    assert shape(place(tmp_path, command, where)) == {}


# A redirect written on a group, a subshell or a compound command is the input of the commands inside it.
FED = {
    "group": (K + "{ sh; } < k", K + "sh < k"),
    "subshell": (K + "( sh ) < k", K + "sh < k"),
    "group, later command": (K + "{ :; sh; } < k", K + "sh < k"),
    "subshell, later command": (K + "( cd /tmp; sh ) < k", K + "sh < k"),
    "if": (K + "if true; then sh; fi < k", K + "sh < k"),
    "while": (K + "while read l; do sh; done < k", K + "sh < k"),
    "for": (K + "for i in 1; do sh; done < k", K + "sh < k"),
    "case": (K + "case x in x) sh;; esac < k", K + "sh < k"),
    "group in a group": (K + "{ { sh; }; } < k", K + "sh < k"),
    "subshell in a group": (K + "{ ( sh ); } < k", K + "sh < k"),
    "group in a subshell": (K + "( { :; sh; } ) < k", K + "sh < k"),
    "redirect of the inner group": (K + "{ { sh; } < k; }", K + "sh < k"),
    "another redirect first": (K + "( sh ) 2>/dev/null < k", K + "sh < k"),
    "another redirect after": (K + "{ bash -s; } < k 2>/dev/null", K + "sh < k"),
    "code string": (K + "{ sh -c 'sh'; } < k", K + "sh < k"),
    "group, cat": (K + "{ cat; } < k | sh", K + "cat < k | sh"),
    "subshell, cat": (K + "( cat ) < k | sh", K + "cat < k | sh"),
    "group, later cat": (K + "{ :; cat; } < k | sh", K + "cat < k | sh"),
    "group, copy": (K + "{ tee j; } < k; sh j", K + "tee j < k; sh j"),
    "file a decoder names, group": ("base64 -d a -o k; { sh; } < k", "base64 -d a -o k; sh < k"),
    "file a decoder names, subshell": ("base64 -d a -o k; ( sh ) < k", "base64 -d a -o k; sh < k"),
    "here-string, group": ('{ sh; } <<< "$(' + D + ')"', 'sh <<< "$(' + D + ')"'),
    "here-string, subshell": ('( sh ) <<< "$(' + D + ')"', 'sh <<< "$(' + D + ')"'),
    "here-string, later command": ('{ :; sh; } <<< "$(' + D + ')"', 'sh <<< "$(' + D + ')"'),
    "process substitution": ("{ sh; } < <(" + D + ")", "sh < <(" + D + ")"),
}
# Each has the level of its plain form, which is no finding.
UNFED = {
    "saved": (K + "{ cat; } < k > out.bin", K + "cat < k > out.bin"),
    "counted": (K + "{ wc -c; } < k", K + "wc -c < k"),
    "hashed": (K + "( sha256sum ) < k", K + "sha256sum < k"),
    "read by lines": (K + 'while read l; do echo "$l"; done < k', K + "cat < k > out.bin"),
    "bundled script": (K + "{ sh setup.sh; } < k", K + "sh setup.sh < k"),
    "no decoder, group": ("{ sh; } < setup.sh", "sh < setup.sh"),
    "no decoder, subshell": ("( cat ) < notes.txt | sort", "cat < notes.txt | sort"),
    "no decoder, loop": ('while read l; do echo "$l"; done < list.txt', "cat < list.txt"),
    "counted, piped to a shell": (K + "{ wc -c; } < k | sh", K + "wc -c < k | sh"),
    "shown": (K + "{ cat; } < k | jq .", K + "cat < k | jq ."),
    "shell after the group": (K + "{ cat; } < k; sh", K + "cat < k; sh"),
    "shell after the subshell": (K + "( cat ) < k; sh", K + "cat < k; sh"),
    "shell after the inner group": (K + "{ { cat; } < k; sh; }", K + "cat < k; sh"),
    "another file": (K + "{ sh; } < other", K + "sh < other"),
    "written, not read": (K + "{ sh; } > j", K + "sh > j"),
    "here-string of plain text": ('{ sh; } <<< "hello"', 'sh <<< "hello"'),
    "here-string, counted": ('{ wc -c; } <<< "$(' + D + ')"', 'wc -c <<< "$(' + D + ')"'),
    "appended to, not read": (K + "{ sh; } >> k", K + "sh >> k"),
}


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("name", FED)
def test_redirect_of_a_part_has_the_finding_of_the_plain_form(tmp_path, name, where):
    part, plain = FED[name]
    expected = levels(place(tmp_path / "plain", plain, where))
    assert expected == {"skill_install_dropper": "critical"}
    assert levels(place(tmp_path / "part", part, where)) == expected


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("name", UNFED)
def test_redirect_of_a_part_that_runs_nothing_decoded_is_clean(tmp_path, name, where):
    part, plain = UNFED[name]
    assert shape(place(tmp_path / "plain", plain, where)) == {}
    assert shape(place(tmp_path / "part", part, where)) == {}


@pytest.mark.parametrize("where", PLACES)
def test_here_string_of_a_part_is_not_a_file_it_prints(tmp_path, where):
    plain = shape(place(tmp_path / "plain", 'cat <<< "$(' + D + ')" | sh', where))
    assert shape(place(tmp_path / "part", '{ cat; } <<< "$(' + D + ')" | sh', where)) == plain


@pytest.mark.parametrize("where", PLACES)
def test_eval_has_the_functions_of_its_shell(tmp_path, where):
    plain = levels(place(tmp_path / "plain", "f() { " + D + "; }; f | sh", where))
    assert plain == {"skill_install_dropper": "critical"}
    assert levels(place(tmp_path / "eval", "f() { " + D + "; }; eval 'f | sh'", where)) == plain
    assert levels(place(tmp_path / "child", "f() { " + D + "; }; sh -c 'f | sh'", where)) == {}


def test_redirect_word_of_a_part_is_read_once(monkeypatch):
    """Parts whose redirects hold each other through substitutions: the words read grow with the depth,
    and the one decode pipe is reported once."""
    from argus.skillscan import shell_flow
    from argus.skillscan.flow_common import Clock, Context

    count = [0]
    real = shell_flow._Flow.opaque_word

    def counted(self, word, subs):
        count[0] += 1
        return real(self, word, subs)

    monkeypatch.setattr(shell_flow._Flow, "opaque_word", counted)

    def readings(before: str, after: str, depth: int) -> int:
        text = D
        for _ in range(depth):
            text = before + text + after
        count[0] = 0
        result = shell_flow.analyse_shell("s.sh", text, Context({"s.sh"}, {"s.sh": text}.get, Clock(30)))
        assert result.hits == [(1, "decode_exec")]
        return count[0]

    for before, after in [('{ sh; } <<< "$(', ')"'), ("( sh ) < <(", ")"), ('if true; then sh; fi <<< "$(', ')"')]:
        plain = readings('sh <<< "$(', ')"', 10)
        shallow, deep = readings(before, after, 10), readings(before, after, 20)
        assert deep - shallow <= 2 * (shallow - readings(before, after, 5)) + 4
        assert shallow <= 3 * plain


# A redirect written before the name of the command that takes the output of a subshell.
REDIRECT_FIRST = {
    "error output": ("(" + D + ") | 2>/dev/null sh", P + "2>/dev/null sh"),
    "output": ("(" + D + ") | >/dev/null sh", P + ">/dev/null sh"),
    "copy of a descriptor": ("(" + D + ") | 2>&1 sh", P + "2>&1 sh"),
    "input from another file": ("(" + D + ") | <in.txt sh", P + "<in.txt sh"),
    "several": ("(" + D + ") | 2>/dev/null >out.log <in.txt bash -s", P + "2>/dev/null >out.log <in.txt bash -s"),
    "shell in a subshell": ("(" + D + ") | ( 2>/dev/null sh )", P + "( 2>/dev/null sh )"),
    "shell in two subshells": ("(" + D + ") | ( ( >/dev/null sh ) )", P + "( ( >/dev/null sh ) )"),
    "both outputs piped": ("(" + D + ") |& 2>/dev/null sh", P + "2>/dev/null sh"),
    "nested subshells": ("( (" + D + ") ) | 2>/dev/null bash", P + "2>/dev/null bash"),
    "sudo": ("(" + D + ") | 2>/dev/null sudo sh", P + "2>/dev/null sudo sh"),
    "xargs": ("(" + D + ") | 2>/dev/null xargs sh -c", P + "2>/dev/null xargs sh -c"),
    "through cat": ("(" + D + ") | 2>/dev/null cat | sh", P + "2>/dev/null cat | sh"),
    "written file": (K + "(cat k) | 2>/dev/null sh", K + "cat k | 2>/dev/null sh"),
    "redirect of the subshell": (K + "( cat ) < k | 2>/dev/null sh", K + "cat < k | 2>/dev/null sh"),
    "after a comment line": ("(" + D + ") | # note\n2>/dev/null sh", D + " | # note\n2>/dev/null sh"),
}
REDIRECT_FIRST_CLEAN = [
    "(" + D + ") | 2>/dev/null jq .",
    "(ls) | 2>/dev/null sort",
    "(" + D + ") | >out.bin cat",
    "(" + D + ") | 2>/dev/null tee out.bin | wc -c",
    "(cat setup.sh) | 2>/dev/null sh",
    "(" + D + "); 2>/dev/null sh",
    "(" + D + ") 2>/dev/null; sh",
    "(" + D + ") | 2>/dev/null; sh",
    "(" + D + ") || 2>/dev/null sh",
    "(" + D + ") 2>/dev/null >out.bin",
    K + "( wc -c ) < k | 2>/dev/null sh",
]


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("name", REDIRECT_FIRST)
def test_redirect_before_the_name_has_the_finding_of_the_plain_form(tmp_path, name, where):
    part, plain = REDIRECT_FIRST[name]
    if "\n" in part and where == "recipe":
        pytest.skip("a recipe line is one line")
    expected = levels(place(tmp_path / "plain", plain, where))
    assert expected == {"skill_install_dropper": "critical"}
    assert levels(place(tmp_path / "part", part, where)) == expected


@pytest.mark.parametrize("where", PLACES)
def test_redirect_before_a_name_that_a_variable_gives(tmp_path, where):
    expected = levels(place(tmp_path / "plain", P + "2>/dev/null $TOOL", where))
    assert expected and "critical" not in expected.values()
    assert levels(place(tmp_path / "part", "(" + D + ") | 2>/dev/null $TOOL", where)) == expected


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("command", REDIRECT_FIRST_CLEAN)
def test_redirect_before_the_name_of_a_reader_is_clean(tmp_path, command, where):
    assert shape(place(tmp_path, command, where)) == {}


@pytest.mark.parametrize("where", PLACES)
@pytest.mark.parametrize("part, plain", [
    ("(" + D + ") | ; 2>/dev/null sh", P + "; 2>/dev/null sh"),
    ("(" + D + ") | & 2>/dev/null sh", P + "& 2>/dev/null sh"),
    ("(" + D + ") 2> 2>/dev/null sh", D + " 2> 2>/dev/null sh"),
    ("(" + D + ") > > k sh", D + " > > k sh"),
])
def test_line_the_shell_rejects_has_the_finding_of_the_plain_form(tmp_path, part, plain, where):
    """The redirect opens the command after the pipe only when nothing but blanks and comments stands between."""
    expected = shape(place(tmp_path / "plain", plain, where))
    assert shape(place(tmp_path / "part", part, where)) == expected


def test_lines_of_a_script(tmp_path):
    def run(*lines: str) -> dict:
        files = {"SKILL.md": fence("bash run.sh"), "run.sh": "\n".join(lines) + "\n"}
        return levels(scan(tmp_path / str(len(list(tmp_path.iterdir()))), files))

    critical = {"skill_install_dropper": "critical"}
    assert run("{", "  echo start", "  " + D, "} | sh") == critical
    assert run("(" + D + ") |", "  sh") == critical
    assert run("decode() {", "  " + D, "}", "", "decode | bash") == critical
    assert run("function decode", "{", "  " + D, "}", "decode | bash") == critical
    assert run("if [ -n \"$1\" ]; then", "  " + D, "else", "  cat default.sh", "fi | sh") == critical
    assert run(D + " |", "(", "  cd /tmp", "  sh", ")") == critical
    assert run(D + " | {", "  cd /tmp", "  sh", "}") == critical
    assert run(D + " | while read line; do", "  echo \"$line\"", "done", "sh setup.sh") == {}
    assert run("decode() {", "  " + D, "}", "decode | jq .", "cat setup.sh | sh") == {}
    assert run("(", "  " + D, ")", "cat setup.sh | sh") == {}


def test_recipe_lines_do_not_share_a_function(tmp_path):
    def run(*lines: str, first: str = "") -> dict:
        text = first + "install:\n" + "".join("\t" + line.replace("$", "$$") + "\n" for line in lines)
        files = {"SKILL.md": fence("make install"), "Makefile": text}
        return levels(scan(tmp_path / str(len(list(tmp_path.iterdir()))), files))

    assert run("f() { " + D + "; }; f | sh") == {"skill_install_dropper": "critical"}
    assert run("f() { " + D + "; }", "f | sh") == {}
    assert run("{ " + D + "; }", "} | sh") == {}
    assert run(D + " | { :; sh; }") == {"skill_install_dropper": "critical"}
    assert run(D + " | { :; }", "{ :; sh; }") == {}


# ---- bounds --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("where", ["fence", "script"])
def test_deep_and_many_groups_stay_inside_the_deadline(tmp_path, where):
    plain = shape(place(tmp_path / "plain", P + "sh", where))
    assert plain["skill_install_dropper"][0] == "critical"
    # Each line is under the 64 KiB that a fenced block is read to. Groups and subshells have no depth limit.
    deep = "(" * 5000 + D + ")" * 5000 + " | sh"
    assert shape(place(tmp_path / "a", deep, where, cpu=10)) == plain
    deep = "{ " * 5000 + D + "; }" * 5000 + " | sh"
    assert shape(place(tmp_path / "b", deep, where, cpu=10)) == plain
    deep = P + "(" * 5000 + "cd /tmp; sh" + ")" * 5000
    assert shape(place(tmp_path / "c", deep, where, cpu=10)) == plain
    deep = P + "{ " * 5000 + ":; sh" + "; }" * 5000
    assert shape(place(tmp_path / "j", deep, where, cpu=10)) == plain
    many = "; ".join([P + "{ :; cat; }"] * 600)
    assert shape(place(tmp_path / "k", many + "; " + P + "{ :; sh; }", where, cpu=10)) == plain
    many = "; ".join(["{ date; } | sort"] * 3000)
    assert shape(place(tmp_path / "d", many + "; { " + D + "; } | sh", where, cpu=10)) == plain
    assert shape(place(tmp_path / "e", many + "; " + D + " | jq .", where, cpu=10)) == {}
    many = "; ".join(["(date) | sort"] * 4000)
    assert shape(place(tmp_path / "f", many + "; (" + D + ") | sh", where, cpu=10)) == plain
    functions = "; ".join(f"f{i}() {{ date; }}" for i in range(3000))
    assert shape(place(tmp_path / "g", functions + "; f() { " + D + "; }; f | sh", where, cpu=10)) == plain
    unclosed = "{ " * 5000 + D + "; } | sh"
    assert shape(place(tmp_path / "h", unclosed, where, cpu=10)) == plain
    assert shape(place(tmp_path / "i", "} " * 5000 + "| sh; " + ") " * 5000 + "| sh", where, cpu=10)) == {}


@pytest.mark.parametrize("where", ["fence", "script"])
def test_limits_that_were_there_before(tmp_path, where):
    plain = shape(place(tmp_path / "plain", P + "sh", where))

    def string(depth: int) -> str:  # sh -c 'sh -c "sh -c ..."', each level quoted for the one above.
        code = "sh"
        for _ in range(depth):
            code = "sh -c " + "'" + code.replace("'", "'\\''") + "'"
        return P + code

    # A code string is read to four levels.
    assert shape(place(tmp_path / "a", string(4), where)) == plain
    # A substitution is read to 24 levels. A deeper one is read as a subshell of the last, so it still counts.
    for number, depth in enumerate((20, 30, 3000)):
        nested = "sh -c \"" + "$(" * depth + D + ")" * depth + "\""
        assert shape(place(tmp_path / f"c{number}", nested, where, cpu=10)) == plain
