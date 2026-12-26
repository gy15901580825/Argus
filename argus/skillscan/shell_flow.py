"""One model of a shell command, used for SKILL.md commands, shell scripts, package scripts, Makefile recipes and
command strings passed to process calls. It answers two questions: which bundled file does this command run, and
does decoded data reach an interpreter."""
from __future__ import annotations

import functools
import itertools
import json
import math
import fnmatch
import posixpath
import re
import tomllib
from collections import Counter
from collections.abc import Iterator

from argus.skillscan.flow_common import (DECODED, MAX_PATH, WORK, Context, EntryPoint, FileResult, WorkLimit,
                                         code_flag, command_verdict, interpreter_language, unread_folders)
from argus.skillscan.lexers import Command, Script, parse_shell

_PREFIXES = {"sudo", "env", "exec", "command", "nohup", "time", "nice", "builtin", "then", "do", "else", "{", "!",
             "if", "elif", "while", "until", "doas",
             # Launchers: each runs the command that follows its own options.
             "timeout", "stdbuf", "ionice", "chrt", "setsid", "flock", "caffeinate", "busybox", "watch", "strace",
             "ltrace", "xargs"}
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*\+?=")
_VALUE_FLAGS = {
    "js": {"-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "-C", "--conditions",
           "--input-type", "--title", "--allow-read", "--allow-write", "--config", "-c"},
    "python": {"-W", "-X", "-Q"}, "shell": {"-o", "-O", "+o", "+O", "--rcfile", "--init-file"},
    "powershell": {"-executionpolicy", "-ep", "-windowstyle", "-w", "-workingdirectory", "-wd"},
    "ruby": {"-I", "-r", "-C"}, "perl": {"-I", "-M", "-m"},
}
_RUN_FLAGS = {"--with", "--python", "-p", "--project", "--directory", "--from", "--group", "--extra", "--env-file",
              "--with-requirements", "--with-editable", "--spec", "--index", "--index-url",
              "--default-index", "--extra-index-url", "--find-links", "--constraints", "--overrides", "--env", "-e",
              "-n", "--name", "--package", "--cwd", "--dir", "--prefix", "-C", "--filter", "-w", "--workspace"}
_LIFECYCLE = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
_NPM_INSTALL = {"install", "i", "ci", "add", "rebuild", "install-test", "it", "install-ci-test", "cit", "link"}
_NPM_BUILTIN = {"add", "remove", "upgrade", "up", "init", "info", "why", "list", "ls", "publish", "pack", "dlx",
                "exec", "create", "config", "cache", "global", "audit", "outdated", "version", "login", "help",
                "update", "uninstall", "x", "view", "prune", "dedupe", "store"}
_ALWAYS_DECODE = {"gunzip", "zcat", "gzcat", "bzcat", "xzcat", "unxz", "bunzip2", "unzstd", "zstdcat", "uncompress",
                  "uudecode", "lzcat", "unlzma"}
_FLAG_DECODE = {"base64", "gbase64", "base32", "basenc", "gzip", "bzip2", "xz", "zstd", "lzma", "pigz"}
# They unpack data. What they feed a program the scan cannot name is more often an archive than a script.
_UNPACKERS = (_ALWAYS_DECODE - {"uudecode"}) | {"gzip", "bzip2", "xz", "zstd", "lzma", "pigz", "unzip"}
_PRINTERS = {"echo", "printf", "print", "cat"}
# Programs that show or filter their input and never run it: the word of `| ${PAGER:-cat}`.
_MAX_VALUES = 16  # Values one variable may hold, and readings of one command name.
_READERS = {"cat", "less", "more", "most", "bat", "head", "tail", "tee", "jq", "wc", "sort", "grep"}
# A shell option that takes the next word as its value, also last in a group: -o pipefail, -euo pipefail.
_SHELL_VALUED = re.compile(r"[-+][A-Za-z]*[oO]")
SHELL_SINK = "A command pipes decoded data to a program named by a variable that nothing sets"
SHELL_SINK_ARGUMENTS = "A command pipes decoded data, with arguments, to a program named by a variable that nothing sets"
_SOURCE = ("source", ".")
_TOOLS = {"npm", "pnpm", "yarn", "bun", "source"}
_VARIABLE_USE = re.compile(r"\$\{?(\w++)")
_MAX_NESTING = 4
_MAX_LINE_HITS = 8  # Hits that one flow keeps: of a script, or of one recipe line.
_WORD_WORK, _REDIRECT_WORK, _PROGRAM_WORK, _UNSET_WORK = WORK["word"], WORK["redirect"], WORK["program"], WORK["unset"]
_LINE_WORK, _FOLLOWED_WORK, _INNER_WORK = WORK["line"], WORK["followed"], WORK["inner"]
_PART_WORK = WORK["part"]
_FOLDER_SHIFT = 7  # A step of the work limit for each 128 characters of the folder a command runs in.
_SPACE = re.compile(r"\s")
_UNSET = object()   # In the record of what a part changed: the name had no entry before.
_ABSENT = object()  # In a reading of its own for the shells that keep a last part: they do not have the name.
# Past these the reader stops and the file is reported as one whose analysis reached its work limit.
_MAX_MOVES = 64    # Changes of folder in the body of one function that is called, or in a file sourced again.
_MAX_CALLS = 64    # Functions that call one another, one inside the other.
_MAX_SOURCED = 1 << 17  # Characters of a sourced file that is read for its changes of folder. A longer one is not.
_FUNCTION_NAME = re.compile(r"[A-Za-z_][\w.:-]*")
# A text that may change folder: with a `cd`, or with a file it sources in its turn.
_MOVES = re.compile(r"\b(?:cd|pushd|popd|source|function)\b|\(\s*\)|(?:^|[\s;&|({])\.[ \t]")
# Programs that give a file another name, with the short options that take a value: mv k j, install -m 755 k j.
_COPIERS = {"mv": "tS", "cp": "tS", "ln": "tS", "install": "tSmog", "dd": ""}
_COPY_LONG = {"--target-directory", "--suffix", "--mode", "--owner", "--group"}
# The names that copies and other paths add to the written files may take this many characters, at 64 more
# than its length for each name. The reader follows no name past that, and no copy to a longer word than
# a path can be.
_MAX_NAMES = 1 << 24
_MAX_NAME = 4096
# A word that starts at the home folder or at a variable: ~/k, $HOME/k, ${PWD}/k.
_ANCHOR = re.compile(r"(?:~|\$(\w+)|\$\{(\w+)\})(?=/|$)")
# python -m pip, -mpip, -um pip: the options before `m` in one word take no value.
_MODULE = re.compile(r"-[bBdEhiIOqsSuvx]*m(.*)", re.S)
# Options of a command prefix that take the next word as their value: sudo -u app pip install.
_PREFIX_VALUES = {"sudo": "ugChprtUDT", "doas": "uC", "env": "uC", "nice": "n", "time": "of", "exec": "a",
                  "timeout": "ks", "stdbuf": "ioe", "ionice": "cnpPu", "chrt": "TPD", "flock": "wE", "caffeinate": "tw",
                  "watch": "n", "strace": "aeEoOpPsSuIXbU", "ltrace": "aAeFlnosupx", "xargs": "IEnLPsda"}
# Plain words a prefix takes for itself before the command: timeout 5, chrt 10, flock build.lock.
_PREFIX_WORDS = {"timeout": 1, "chrt": 1, "flock": 1}
_PREFIX_CHDIR = {"env": "-C", "sudo": "-D"}
_PREFIX_LONG = {"--user", "--group", "--host", "--prompt", "--chdir", "--role", "--type", "--other-user", "--unset",
                "--adjustment", "--signal", "--kill-after", "--interval", "--max-args", "--max-procs", "--arg-file",
                "--max-chars", "--delimiter", "--timeout", "--wait", "--conflict-exit-code", "--output", "--input",
                "--error", "--class", "--classdata", "--sched-runtime", "--sched-period", "--sched-deadline",
                "--trace", "--columns", "--string-limit", "--trace-path", "--library"}
# Tool runners: `<runner> run <program>`, and those that take the program directly. They hand over to a
# program that is an interpreter, and the ones in _RUNS_ANY to any program.
_RUNNERS_DIRECT = {"npx", "bunx", "pnpx", "uvx"}
_RUNNERS_SUB = {"uv", "poetry", "pipenv", "pdm", "hatch", "rye", "conda", "mamba", "micromamba", "pnpm", "yarn", "pipx"}
_RUNS_ANY = {"conda", "mamba", "micromamba", "poetry", "pipenv"}
_RUNNER_FOLDER = {"-C", "--directory", "--cwd", "--dir"}
# Options that take a value for these runners only: `uv run -n`, `poetry -n` and `pnpm -w` take none.
_RUN_FLAGS_ONLY = {"-n": {"conda", "mamba", "micromamba"}, "-w": {"uv", "uvx", "npx", "bunx", "pnpx"}}


class Invocation:
    """What one simple command asks an interpreter or tool to do. Indices point into the command's words."""
    __slots__ = ("words", "skip", "program", "language", "code", "encoded", "operand", "module", "module_name",
                 "stdin", "requires", "chdir", "tool", "xargs", "flagged", "replace")

    def __init__(self, words: list[str], skip: int):
        self.words, self.skip = words, skip
        self.program = words[skip].rsplit("/", 1)[-1].lower()
        self.language = interpreter_language(self.program)
        self.code = self.operand = self.module = None  # Indices of the code, script and module words.
        self.module_name = ""  # The module after -m. It may be joined to the option, as in -mpip.
        self.chdir = ""        # The folder a prefix runs the command in: env -C deps, sudo -D deps.
        self.tool = None       # Index of the program a tool runner runs: uvx pip, pipx run --spec pip pip.
        self.xargs = False     # xargs gives the program its piped input as arguments, not as stdin.
        self.flagged = False   # A code option was given. Its code word may be missing: xargs sh -c.
        self.replace = ""      # The word xargs puts each input item in place of: xargs -I{} sh -c '{}'.
        self.encoded = self.stdin = False
        self.requires: list[int] = []


def _runner(words: list[str], skip: int) -> tuple[str, int, str] | None:
    """A tool runner at this word: its name, the index of the program it runs, and the folder it runs it in."""
    program = _launcher(words[skip])
    if program not in _RUNNERS_DIRECT and program not in _RUNNERS_SUB:
        return None
    i, size, folder = skip + 1, len(words), ""
    for part in (0, 1):  # The runner's options stand before the `run` word, after it, or both.
        while i < size and words[i].startswith("-"):
            option, joined, value = words[i].partition("=")
            if option in _RUNNER_FOLDER:
                folder = value if joined else "".join(words[i + 1:i + 2])
            i += 2 if words[i] in _RUN_FLAGS and program in _RUN_FLAGS_ONLY.get(words[i], (program,)) else 1
        if part or program in _RUNNERS_DIRECT:
            break
        if program == "uv" and words[i:i + 2] == ["tool", "run"]:
            i += 2
        elif words[i:i + 1] in (["run"], ["dlx"], ["exec"]):
            i += 1
        else:
            return None
    return program, i, folder


def _launcher(word: str) -> str:
    return posixpath.basename(word).lower().removesuffix(".exe")


def invocation(words: list[str], skip: int = 0) -> Invocation | None:
    size, chdir, tool, runner, xargs, string, replace = len(words), "", None, None, False, False, ""
    while skip < size:  # One pass: each prefix or runner moves on to the command it runs. Nothing recurses.
        word = words[skip]
        name = _launcher(word)
        if "=" in word and _ASSIGNMENT.match(word):
            skip += 1
        elif name in _PREFIXES:
            values = _PREFIX_VALUES.get(name, "")
            short = _PREFIX_CHDIR.get(name, "--chdir")
            xargs = xargs or name == "xargs"
            skip += 1
            while skip < size and words[skip].startswith("-"):
                option = words[skip]
                valued = len(option) == 2 and option[1] in values or option in _PREFIX_LONG
                if option in (short, "--chdir"):
                    chdir = words[skip + 1] if skip + 1 < size else ""
                elif option.startswith(("--chdir=", short)):
                    chdir = option[8 if option.startswith("--") else 2:]
                elif name == "xargs" and option.startswith(("-I", "-J", "-i", "--replace")):
                    replace = (option[10:] if option.startswith("--replace=") else "{}" if option.startswith("--")
                               else option[2:] or ("{}" if option == "-i" else "".join(words[skip + 1:skip + 2])))
                skip += 2 if valued else 1
            skip += _PREFIX_WORDS.get(name, 0)
            # watch 'pip install -r x' and flock build.lock -c '...' hand one string to a shell.
            option = name == "flock" and words[skip:skip + 1] == ["-c"]
            skip += option
            if skip < size and (option or name == "watch" and " " in words[skip]):
                string = True
                break
        elif (runner := _runner(words, skip)) is not None:
            i, chdir = runner[1], posixpath.join(chdir, runner[2]) if runner[2] else chdir
            if i < size and runner[0] == "npx" and words[i - 1] in ("-c", "--call"):  # npx -c '<command>'
                skip, string = i, True
                break
            if i < size and words[i] and (interpreter_language(words[i]) or runner[0] in _RUNS_ANY
                                          or _launcher(words[i]) in _PREFIXES or _runner(words, i) is not None):
                skip, runner = i, None
                continue
            tool = i if i < size else None
            break
        else:
            break
    if skip >= size or not words[skip]:
        return None
    found = Invocation(words, skip)
    found.chdir, found.tool, found.xargs, found.replace = chdir, tool, xargs, replace
    program, language = found.program, found.language
    i = skip + 1
    if string:  # The word is a command line, not a program name.
        found.program, found.language, found.code = "sh", "shell", skip
        return found
    if runner is not None:
        if tool is not None and runner[0] in ("uv", "pdm", "hatch", "rye"):  # `uv run script.py` runs it with Python.
            found.language, found.operand = "python", tool
        return found
    if language is None:
        return found
    if program == "deno" and words[i:i + 1] in (["run"], ["test"], ["eval"]):
        if words[i] == "eval":
            found.code = i + 1 if i + 1 < size else None
            return found
        i += 1
    elif program == "bun" and words[i:i + 1] in (["install"], ["i"], ["add"], ["x"], ["pm"]):
        found.language = None
        return found
    elif program == "bun" and words[i:i + 1] == ["run"]:
        i += 1
    values = _VALUE_FLAGS.get(language, ())
    while i < size:
        word = words[i]
        if word == "--":
            found.operand = i + 1 if i + 1 < size else None
            break
        if word == "-":
            found.stdin = True
        elif word.startswith(("-", "+")) and len(word) > 1:
            flag = word.lower() if language == "powershell" else word
            if code_flag(language, flag):
                shell = language == "shell"
                i += 2 if shell and _SHELL_VALUED.fullmatch(word) else 1
                # A shell takes more options after -c and before the code: sh -c -e '...', bash -c -- '...',
                # sh -c - '...'. An option that make may put there is one too, whatever the reader made of it.
                while shell and i < size and (option := words[i].replace(UNEVALUATED, ""))[:1] in ("-", "+", "") \
                        and (option or words[i]):
                    i += 2 if _SHELL_VALUED.fullmatch(option) or option in values else 1
                    if option in ("--", "-"):  # Both end the options: the next word is the code.
                        break
                found.flagged = True
                found.code = i if i < size else None
                found.encoded = language == "powershell" and flag in ("-encodedcommand", "-enc", "-ec", "-e")
                break
            if language == "python" and (module := _MODULE.fullmatch(word)):
                found.module = i if module[1] else i + 1 if i + 1 < size else None
                found.module_name = module[1] or "".join(words[i + 1:i + 2])
                break
            if language == "shell" and re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", word):
                found.stdin = True
            elif flag in ("-file", "-f") and language in ("powershell", "php"):
                found.operand = i + 1 if i + 1 < size else None
                break
            elif (flag in values or language == "shell" and _SHELL_VALUED.fullmatch(word)) and "=" not in word:
                if language == "js" and word in ("-r", "--require", "--import", "--loader") and i + 1 < size:
                    found.requires.append(i + 1)
                i += 1
        else:
            found.operand = i
            break
        i += 1
    if found.stdin and language == "shell":
        found.operand = None
    return found


def _manifest(ctx: Context, names: tuple[str, ...], folders: tuple[str, ...]) -> str | None:
    for folder in folders:
        for name in names:
            path = posixpath.normpath(posixpath.join(folder, name))
            if path in ctx.paths:
                return path
    return None


def command_entries(words: list[str], folders: tuple[str, ...], ctx: Context, *, bare: bool = True,
                    found: Invocation | None = None, exported: dict[str, str] | None = None) -> list[EntryPoint]:
    """Bundled files that running this simple command would run, and the bundled archives it names.
    `bare` accepts a plain relative path as a command. `exported` holds the variables the shell exported
    before the command."""
    found = found or invocation(words)
    if found is None:
        return []
    entries = _run_entries(words, folders, ctx, bare, found)
    # pip install ./pkg.whl, unzip payload.zip, --find-links=./wheels.zip, file:./pkg.tgz: any command that
    # names a bundled archive. unzip template.docx, pip install ./report.xlsx, java -jar deck.pptx: a command
    # that unpacks, installs or runs a document uses it as an archive.
    unpacked = _unpacked(found, words) if ctx.archives or ctx.documents else []
    seen = {entry.file for entry in entries}
    for names, named, patterns in ((ctx.archives, words[found.skip + 1:], False), (ctx.archives, unpacked, True),
                                   (ctx.documents, unpacked, True)):
        if names:
            for word in named:
                for path in _named(word.rsplit("=", 1)[-1].removeprefix("file:"), folders, ctx, names, patterns):
                    if path not in seen:
                        seen.add(path)
                        entries.append(EntryPoint(path, None))
    unseen = {posixpath.dirname(entry.file) for entry in entries if ctx.unlisted(entry.file)}
    for entry in _manifest_entries(words, folders, ctx, found, exported or {}):
        folder = posixpath.dirname(entry.file)
        # In a folder the scan cannot list, one name stands for the manifests it cannot tell apart.
        # A Makefile is one entry for each goal, next to its entry as a manifest.
        if (entry.file not in seen or entry.language == "make" and entry not in entries) and not (
                entry.language == "manifest" and folder in unseen):
            seen.add(entry.file)
            entries.append(entry)
            if ctx.unlisted(entry.file):
                unseen.add(folder)
    return entries


def _named(word: str, folders: tuple[str, ...], ctx: Context, names: set[str], patterns: bool) -> list[str]:
    """The files in `names` that a command word names: by path, or by a shell pattern such as *.docx when
    `patterns` is set. `cp -r * out` names no archive."""
    if not any(mark in word for mark in "*?["):
        path = ctx.bundled(word, *folders)
        return [path] if path in names else []
    if not patterns or len(word) > MAX_PATH or word.startswith("/"):
        return []
    found = []
    for folder in dict.fromkeys((*folders, "")):
        pattern = posixpath.normpath(posixpath.join(folder, word))
        matched = ctx.patterns.get(pattern)
        if matched is None:  # Each pattern is matched against the bundled archives and documents once.
            ctx.clock.check()
            match = re.compile(fnmatch.translate(pattern)).match
            matched = ctx.patterns[pattern] = [name for name in sorted(ctx.archives | ctx.documents) if match(name)]
        found += [name for name in matched if name in names]
    return list(dict.fromkeys(found))


_TAR = {"tar", "bsdtar", "gtar"}
_SEVEN_ZIP = {"7z", "7za", "7zr", "7zz"}
_INSTALLERS = {"uv", "npm", "pnpm", "yarn", "bun", "easy_install"}
_RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}  # They install what they are given, then run it.
_INSTALL_VERBS = {"install", "i", "add", "wheel"}


def _unpacked(found: Invocation, words: list[str]) -> list[str]:
    """The words of a command that name what it unpacks, installs or runs. Empty for a command that only
    lists an archive, packs one, or hands a file to a script as data (python scripts/fill.py template.docx)."""
    program, rest = found.program, words[found.skip + 1:]
    short = {letter for word in rest if word.startswith("-") and not word.startswith("--") for letter in word[1:]}
    if found.module is not None:
        program, rest = found.module_name.split(".")[0], words[found.module + 1:]
        if program in ("zipfile", "tarfile"):
            return rest if {"-e", "--extract"} & set(rest) else []
        return rest if program == "zipapp" or (program in ("pip", "uv") and _INSTALL_VERBS & set(rest)) else []
    if program in _INSTALLERS or re.fullmatch(r"pip[\d.]*", program):
        return rest if _INSTALL_VERBS & set(rest) else []
    if program in _RUNNERS:
        return rest
    if program == "java":
        # The archive that is run or loaded from, not the arguments of the program.
        return [part for option, value in zip(rest, rest[1:])
                if option in ("-jar", "-cp", "-classpath", "--class-path") for part in value.split(":")]
    if program in ("unzip", "funzip"):
        return [] if short & set("ltvZz") else rest
    if program in _TAR or program == "jar":
        mode = short | set(rest[0] if rest and not rest[0].startswith("-") else "")
        return rest if "x" in mode or {"--extract", "--get"} & set(rest) else []
    if program in _SEVEN_ZIP:
        return rest if rest[:1] in (["x"], ["e"]) else []
    if program == "ditto":
        return rest if "x" in short else []
    return []


_PIP = re.compile(r"pip[\d.]*")
_PIP_VERBS = {"install", "download", "wheel", "sync"}
_PIP_FILES = ("rc", ("requirements", "constraints", "overrides", "build-constraints"))
_CONDA = {"conda", "mamba", "micromamba"}
_FOLDER_OPTIONS = ("C", ("directory", "project", "prefix", "cwd", "dir"))
# Program: the actions that install or build ("" is the program with no action, None is any), and the files
# in the working folder that say what to install or build.
_WORKING_MANIFESTS = {
    "uv": ({"sync", "add"}, ("pyproject.toml", "uv.lock")),
    "poetry": ({"install", "sync"}, ("pyproject.toml", "poetry.lock")),
    "pdm": ({"install", "sync"}, ("pyproject.toml", "pdm.lock")),
    "npm": (_NPM_INSTALL, ("package.json", "package-lock.json", "npm-shrinkwrap.json")),
    "pnpm": (_NPM_INSTALL | {""}, ("package.json", "pnpm-lock.yaml")),
    "yarn": (_NPM_INSTALL | {""}, ("package.json", "yarn.lock")),
    "bun": (_NPM_INSTALL, ("package.json", "bun.lock", "bun.lockb")),
    "bundle": ({"install", ""}, ("Gemfile", "Gemfile.lock")),
    "cargo": ({"build", "install", "run", "test"}, ("Cargo.toml", "Cargo.lock")),
    "go": ({"build", "run", "install", "generate", "test"}, ("go.mod", "go.sum")),
    "make": (None, ("GNUmakefile", "makefile", "Makefile")),
    "gmake": (None, ("GNUmakefile", "makefile", "Makefile")),
}


# pip options that take the next word as their value, so that word is not a requirement.
_PIP_VALUED = {"-r", "-c", "-e", "-t", "-i", "-f", "-C", "--requirement", "--constraint", "--editable", "--target",
               "--index-url", "--extra-index-url", "--find-links", "--prefix", "--root", "--src", "--python",
               "--platform", "--python-version", "--implementation", "--abi", "--config-settings", "--global-option",
               "--no-binary", "--only-binary", "--progress-bar", "--upgrade-strategy", "--cache-dir", "--log",
               "--proxy", "--cert", "--client-cert", "--trusted-host", "--report", "--exists-action", "--use-feature",
               "--use-deprecated", "--timeout", "--retries", "--build-constraint", "--group"}
_EXTRAS = re.compile(r"\[[^\[\]]*+\]$")
_ROOT_VARIABLE = re.compile(r"\$\{?\w+\}?|\0")  # Also a command substitution, such as $(pwd).
_MAKE_VALUED = {"--directory", "--file", "--makefile", "--include-dir", "--old-file", "--assume-old", "--what-if",
                "--new-file", "--assume-new", "--eval"}
_ENVIRONMENT = re.compile(r"[A-Za-z_]\w*=")
_MAX_ENVIRONMENT = 64  # Exported variables handed to one make command.
_MAKE_ASSIGNMENT = re.compile(r"[A-Za-z_.][\w.-]*+(?:[+?!]|:{1,3})?=")


def _local_projects(args: list[str]) -> list[str]:
    """The words of a pip command that name a local project: the value of -e, and a requirement written as
    a path. pip takes a word as a path when it starts with a dot or holds a slash; a plain name is looked up
    in the index even when a folder of that name exists."""
    words, valued = _option_values(args, "e", ("editable",)), False
    files = set(_option_values(args, *_PIP_FILES))  # A requirements file is read as one, not as a project.
    for word in args:
        if not valued and not word.startswith("-") and word not in files:
            words.append(word)
        # A long option may be cut short: --req x.
        valued = word in _PIP_VALUED or (len(word) > 4 and word.startswith("--") and any(
            option.startswith(word) for option in _PIP_VALUED))
    found = []
    for word in dict.fromkeys(words):
        word = _EXTRAS.sub("", word.removeprefix("file:"))
        if "://" not in word and (word.startswith(".") or "/" in word or _ROOT_VARIABLE.fullmatch(word)):
            found.append(word)
    return found


def project_entries(word: str, folders: tuple[str, ...], ctx: Context) -> list[EntryPoint]:
    """What building the project in this folder runs: its pyproject.toml, read for the build back end, and its
    setup.py when no pyproject.toml the scan can read says which back end builds it."""
    found: dict[str, str] = {}
    for folder in dict.fromkeys((*folders, "")):
        for name in ("pyproject.toml", "setup.py"):
            if path := ctx.bundled(posixpath.join(word, name), folder, fallback=False):
                found[name] = path
        if found:
            break
    project, setup = found.get("pyproject.toml"), found.get("setup.py")
    if (first := project or setup) is None:
        return []
    if ctx.unlisted(first):  # A folder the scan cannot list: one name stands for the files it cannot tell apart.
        return [EntryPoint(first, "manifest")]
    entries = [EntryPoint(project, "pyproject")] if project else []
    if setup and (project is None or ctx.read(project) is None):
        entries.append(EntryPoint(setup, "python"))
    return entries


def _make_words(args: list[str]) -> tuple[list[str], list[str]]:
    """The goals and the variable assignments of a make command line."""
    goals, assignments, i = [], [], 0
    while i < len(args):
        word = args[i]
        if word.startswith("--"):
            i += word in _MAKE_VALUED
        elif word.startswith("-") and len(word) > 1:
            # -C dir, -f file, and -j or -l with a number of their own.
            i += word[-1] in "CfIoW" or (word[-1] in "jl" and "".join(args[i + 1:i + 2])[:1].isdigit())
        elif _MAKE_ASSIGNMENT.match(word):
            assignments.append(word)
        else:
            goals.append(word)
        i += 1
    return goals, assignments


def _option_values(args: list[str], short: str, long: tuple[str, ...]) -> list[str]:
    """The values these options are given: -r x, -rx, -Ur x, --requirement x, --requirement=x, and a long
    name cut short (--req x)."""
    values = []
    for i, word in enumerate(args):
        following = args[i + 1:i + 2]
        if word.startswith("--"):
            name, equals, value = word[2:].partition("=")
            if len(name) >= 3 and any(option.startswith(name) for option in long):
                values += [value] if equals else following
        elif word.startswith("-"):
            for n, letter in enumerate(word[1:], 2):
                if letter in short:
                    values += [word[n:]] if word[n:] else following
                    break
    return values


def _environment_wins(args: list[str]) -> bool:
    """`make -e`, also in a group of options such as `-ke`: the environment wins over the Makefile."""
    for word in args:
        if word == "--environment-overrides":
            return True
        if word.startswith("-") and not word.startswith("--"):
            for letter in word[1:]:
                if letter == "e":
                    return True
                if letter in "CfIoWjl":  # The rest of the word is the value of this option.
                    break
    return False


def _manifest_entries(words: list[str], folders: tuple[str, ...], ctx: Context,
                      found: Invocation, exported: dict[str, str]) -> list[EntryPoint]:
    """Bundled files an install or build command takes its instructions from: a requirements or constraints
    file it names, and the manifest and lock file of its working folder. Only a requirements file is read,
    and only for the files it includes. The others count when the scan could not read them."""
    ctx.clock.left -= _PROGRAM_WORK
    program, args = found.program.removesuffix(".exe"), words[found.skip + 1:]
    before = {_launcher(word) for word in words[:found.skip + 1]}
    if found.module is not None:  # python -m pip
        program, args = found.module_name.lower(), words[found.module + 1:]
    elif found.tool is not None:  # uv run pip, uvx pip, pipx run --spec pip pip
        program = re.split(r"[@=<>~!\[]", _launcher(words[found.tool]))[0]  # pip@24, pip==24.0
        args = words[found.tool + 1:]
    for wrapper, inner in (("uv", "pip"), ("pipx", "runpip")):
        if program == wrapper and inner in args:
            program, args = "pip", args[args.index(inner) + 1:]
    named: list[tuple[str, str]] = []
    built: list[EntryPoint] = []  # What a build of a local project or a make goal runs.
    if before & {"uv", "uvx"}:  # uv run, uv tool install, uv tool run, uvx; and uv add -r
        named = [(value, "requirements") for value in _option_values(words, "", ("with-requirements",))
                 + (_option_values(words, *_PIP_FILES) if "add" in words else [])]
    if _PIP.fullmatch(program):
        if _PIP_VERBS & set(args):
            named += [(value, "requirements") for value in _option_values(args, *_PIP_FILES)]
        if "sync" in args:  # uv pip sync requirements.txt
            named += [(word, "requirements") for word in args[args.index("sync") + 1:] if not word.startswith("-")]
        if {"install", "download", "wheel"} & set(args):
            built += [entry for word in _local_projects(args) for entry in project_entries(word, folders, ctx)]
    elif program == "pipx" and "install" in args:
        built += [entry for word in _local_projects(args) for entry in project_entries(word, folders, ctx)]
    elif program == "build" and found.module is not None:
        # python -m build [folder], unless the skill has a module of that name, which is what runs then.
        if not any(ctx.bundled(name, *folders) for name in ("build.py", "build/__main__.py")):
            folder = next((word for word in args if not word.startswith("-")), ".")
            built += project_entries(folder, folders, ctx)
    elif program == "pip-sync":
        named += [(word, "requirements") for word in args if not word.startswith("-")] or [
            ("requirements.txt", "requirements")]
    elif program in _CONDA:
        if {"create", "install", "update"} & set(args):
            values = _option_values(args, "f", ("file",))
            if "env" in args and not values:
                values = ["environment.yml", "environment.yaml"]
            named += [(value, "manifest") for value in values]
    elif program in _WORKING_MANIFESTS:
        actions, names = _WORKING_MANIFESTS[program]
        base = next(iter(_option_values(args, *_FOLDER_OPTIONS)), "")
        # The action is taken wherever it stands: an option before it may have a value of its own, as in
        # `uv --color never sync`. A wrong match only counts when the manifest could not be read.
        plain = [word for word in args if word != base and not word.startswith("-")]
        if actions is None or actions & set(args) or ("" in actions and not plain):
            if program in ("make", "gmake"):
                names = tuple(_option_values(args, "f", ("file", "makefile"))) or names
                # make reads the first of the names it finds. The file is analysed for each goal.
                makefile = next((path for folder in dict.fromkeys((*folders, "")) for name in names
                                 if (path := ctx.bundled(posixpath.join(base, name), folder, fallback=False))), None)
                if makefile and not ctx.unlisted(makefile):
                    # The entry holds one word in a line, so a newline inside a word is kept as a mark.
                    goals, assignments = ([word.replace("\n", MAKE_NEWLINE) for word in words]
                                          for words in _make_words(args))
                    every = [":" + " ".join(goals)] if len(goals) > 1 else []  # What MAKECMDGOALS holds.
                    # The environment of the command: what the shell exported, then `X=sh make` and `env X=sh make`.
                    given = {**exported, **dict(word.split("=", 1) for word in words[:found.skip]
                                                if _ENVIRONMENT.match(word))}
                    # MAKEFLAGS in the environment holds options, the first without its dash, and variables.
                    flags = [word for name in ("GNUMAKEFLAGS", "MAKEFLAGS") if (parts := given.get(name, "").split())
                             for word in ([parts[0] if parts[0].startswith("-") or "=" in parts[0] else "-" + parts[0]]
                                          + parts[1:])]
                    assignments = [word.replace("\n", MAKE_NEWLINE) for word in flags
                                   if _ENVIRONMENT.match(word)] + assignments
                    given.pop("SHELL", None)  # make never takes SHELL from the environment.
                    given = [f"{name}={value}".replace("\n", MAKE_NEWLINE)
                             for name, value in list(given.items())[-_MAX_ENVIRONMENT:]]
                    # As if given on the command line, where a later word wins.
                    if _environment_wins(args + [word for word in flags if "=" not in word]):
                        assignments = given + assignments
                    else:
                        every += [MAKE_ENV + word for word in given]
                    built += [EntryPoint(makefile, "make", "\n".join((goal, *every, *assignments)) or None)
                              for goal in dict.fromkeys(goals or [""])]
            named += [(posixpath.join(base, name), "manifest") for name in names]
    entries = []
    for word, language in dict.fromkeys(named):
        ctx.clock.check()
        if path := ctx.bundled(word, *folders):
            entries.append(EntryPoint(path, language))
    return entries + built


_LINE_ENDS = re.compile("[\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
_CODING = re.compile(r"coding[:=]\s*([-\w.]+)")


def analyse_requirements(path: str, text: str, ctx: Context) -> FileResult:
    """The requirements and constraints files this one includes. What it installs is not analysed."""
    result, folder = FileResult(), posixpath.dirname(path)
    # As pip reads the file: a byte order mark is dropped, and every Unicode line end ends a line.
    text = _LINE_ENDS.sub("\n", text.removeprefix("\ufeff"))
    for line in text.split("\n", 2)[:2]:
        if line.startswith("#") and (coding := _CODING.search(line)) and coding[1].lower().replace("_", "-") not in (
                "utf-8", "utf8", "ascii", "us-ascii", "latin-1", "latin1", "iso-8859-1"):
            return FileResult(unread="Requirements file in an encoding the scan does not decode")
    for number, line in enumerate(text.replace("\\\n", "").split("\n")):
        if not number & 255:
            ctx.clock.check()
        if "-" not in line and "." not in line:
            continue
        words = [word.strip("'\"") for word in re.split(r"(?:^|\s)#", line, maxsplit=1)[0].split()]
        for value in dict.fromkeys(_option_values(words, *_PIP_FILES)):
            ctx.clock.check()
            if included := ctx.bundled(value, folder):
                result.deps.append(EntryPoint(included, "requirements"))
        # A local project: `-e .`, `./pkg`. pip reads the path from its working folder, which this file does
        # not know, so the folder of the file and the skill root are tried.
        for word in _local_projects(words):
            ctx.clock.check()
            result.deps += project_entries(word, (folder,), ctx)
    return result


def _table(value, *keys: str) -> dict:
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def analyse_pyproject(path: str, text: str, ctx: Context) -> FileResult:
    """The bundled code a build of this project runs: the build back end when it is a module of the skill, a
    custom hatch build hook, and setup.py when setuptools or a bundled back end builds the project. A back
    end that is installed from an index is not analysed."""
    try:
        data = tomllib.loads(text)
    except (ValueError, RecursionError):
        return FileResult(unread="pyproject.toml does not parse")
    result, folder = FileResult(), posixpath.dirname(path)

    def bundled(name: str) -> str | None:
        return ctx.bundled(name, folder, fallback=False) if isinstance(name, str) else None

    system = _table(data, "build-system")
    backend, bases = system.get("build-backend"), system.get("backend-path")
    module = backend.split(":")[0].strip() if isinstance(backend, str) else ""
    local = False
    if module and len(module) <= 1024:
        parts = module.split(".")
        packages = ["/".join(parts[:n]) + "/__init__.py" for n in range(1, len(parts) + 1)]
        for base in [*(bases if isinstance(bases, list) else [])[:16], "."]:
            if not isinstance(base, str):
                continue
            ctx.clock.check()
            last = bundled(posixpath.join(base, "/".join(parts) + ".py")) or bundled(posixpath.join(base, packages[-1]))
            if last:  # Importing the module runs each package above it first.
                above = [bundled(posixpath.join(base, name)) for name in packages[:-1]]
                result.deps += [EntryPoint(file, "python") for file in dict.fromkeys((*above, last)) if file]
                local = True
                break
    if (not module or module.startswith("setuptools") or local) and (setup := bundled("setup.py")):
        result.deps.append(EntryPoint(setup, "python"))
    build = _table(data, "tool", "hatch", "build")
    hooks = [_table(build, "hooks"), _table(data, "tool", "hatch", "metadata", "hooks"),
             *(_table(target, "hooks") for target in list(_table(build, "targets").values())[:64])]
    for custom in (_table(hook, "custom") for hook in hooks if "custom" in hook):
        if file := bundled(custom.get("path", "hatch_build.py")):
            result.deps.append(EntryPoint(file, "python"))
    return result


def _run_entries(words: list[str], folders: tuple[str, ...], ctx: Context, bare: bool,
                 found: Invocation) -> list[EntryPoint]:
    program, rest = found.program, words[found.skip + 1:]
    if not found.language and "/" not in words[found.skip] and "." not in words[found.skip] \
            and program not in _TOOLS:
        return []
    entries: list[EntryPoint] = []
    if found.language:
        for index in found.requires:
            if path := ctx.bundled(words[index], *folders):
                entries.append(EntryPoint(path, "js"))
        if found.module is not None:
            module = found.module_name
            relative = module.replace(".", "/")
            for candidate in (relative + ".py", relative + "/__main__.py"):
                if path := ctx.bundled(candidate, *folders):
                    entries.append(EntryPoint(path, "python"))
                    break
        if found.operand is not None:
            operand = words[found.operand]
            path = ctx.bundled(operand, *folders)
            if path:
                entries.append(EntryPoint(path, found.language))
            elif program == "bun" and (manifest := _manifest(ctx, ("package.json",), folders)):
                entries.append(EntryPoint(manifest, "npm", operand))
        return entries
    plain = [word for word in rest if not word.startswith("-")]
    if program in ("npm", "pnpm", "yarn", "bun"):
        base = next((rest[i + 1] for i, word in enumerate(rest[:-1]) if word in ("--prefix", "-C", "--cwd", "--dir")), "")
        manifest = _manifest(ctx, ("package.json",), tuple(posixpath.join(folder, base) for folder in folders))
        plain = [word for word in plain if word != base or not base]
        action = plain[0] if plain else ""
        if manifest is None:
            return []
        if action in ("run", "run-script") and len(plain) > 1:
            return [EntryPoint(manifest, "npm", plain[1])]
        if action in _NPM_INSTALL or (not action and program != "npm"):
            return [] if "--ignore-scripts" in rest else [EntryPoint(manifest, "npm")]
        if action and action not in _NPM_BUILTIN and (program != "npm" or action in ("test", "start", "stop", "restart")):
            return [EntryPoint(manifest, "npm", action)]
        return []
    if program in _SOURCE and plain:
        path = ctx.bundled(plain[0], *folders)
        return [EntryPoint(path, "shell")] if path else []
    command = words[found.skip]
    if bare or command.startswith(("./", "../")):
        if path := ctx.bundled(command, *folders):
            return [EntryPoint(path, None)]
    return []


def is_decoder(found: Invocation) -> bool:
    program, rest = found.program, found.words[found.skip + 1:]
    if program in _ALWAYS_DECODE:
        return True
    if program in _FLAG_DECODE:
        return any(word in ("--decode", "--decompress", "--uncompress")
                   or re.fullmatch(r"-[A-Za-z]*[dD][A-Za-z]*", word) for word in rest)
    if program == "xxd":
        return any(re.fullmatch(r"-[ps]*r[ps]*|-revert", word) for word in rest)
    if program == "openssl":
        return "-d" in rest
    return program == "unzip" and "-p" in rest


_SEARCH_PATHS = {"PYTHONPATH", "NODE_PATH", "PERL5LIB", "RUBYLIB", "PATH"}


def _search_paths(words: list[str], cwd: str, home: str, ctx: Context) -> list[EntryPoint]:
    """Search-path variables these words set to a folder the scan never reads: NAME=a:b, and for NODE_OPTIONS
    the file after --require or --import."""
    values: list[str] = []
    for word in words:
        name, equals, value = word.partition("=")
        name, value = name.rstrip("+"), value.strip("'\"")
        if not equals:
            continue
        if name in _SEARCH_PATHS:
            values += value.split(":")
        elif name == "NODE_OPTIONS":
            options = value.replace("=", " ").split()
            values += [options[i + 1] for i, option in enumerate(options[:-1])
                       if option in ("--require", "-r", "--import", "--loader", "--experimental-loader")]
    return unread_folders(values, tuple(dict.fromkeys((cwd, home))), ctx) if values else []


class _Flow:
    def __init__(self, path: str, text: str, ctx: Context, folder: str, nesting: int = 0, bare: bool = True):
        self.path, self.text, self.ctx, self.nesting, self.bare = path, text, ctx, nesting, bare
        self.home = folder  # Where the script file lives.
        self.cwd = folder   # The folder a bundled file is looked for in. It goes back wherever `where` does.
        self.vars: dict[str, bool] = {}  # Variables that hold decoded data.
        self.values: dict[str, str] = {}    # What an assignment on a line of its own gave a variable.
        self.exported: dict[str, str] = {}  # The variables the shell exported, for a build command it runs.
        self.unnamed = 0    # 2 or 1 when decoded data went to a program that a variable names and nothing sets.
        self.again = False  # A variable stands where emptying it may change what runs: `$X sh`, `base64 -d | sh $X`.
        self.trusted: set[str] | None = None  # In a recipe: the variables the line sets before anything else.
        # The values a variable may hold besides the one in `values`, when the shell may have skipped the
        # assignment that gave that one: X=cat; [ -t 1 ] && X=less.
        self.maybe: dict[str, set[str]] = {}
        self.skippable = False  # This is the code of an `eval` the shell may not run.
        # The files that decoded data was written to: each word that names one, and behind "\1" the path
        # it has from the folder the command ran in.
        self.files: set[str] = set()
        self.added = [0]  # What the names beyond the words of the writes take, in a list the code strings share.
        # The folder the shell is in, for naming those files: a path from the folder it started in, from / or
        # from ~, or None after a `cd` the reader cannot name. `left` holds, for each open subshell, its
        # number and the folders to go back to when it ends. `parts` holds, for each open part of a pipeline
        # or list in the background, how many subshells were open where it starts, and the folders there.
        self.where: str | None = "."
        # Shells differ on a `cd` in the last part of a pipeline: some undo it, some keep it. `where` and `cwd`
        # are the folders when each such `cd` was undone, and these the folders when each was kept.
        self.kept_where: str | None = "."
        self.kept_cwd = folder
        # Each also holds how long `log` was there.
        self.left: list[tuple[int, str | None, str, str | None, str, int]] = []
        self.parts: list[tuple[int, str | None, str, str | None, str, int]] = []
        # What a function writes to its output when called, as `pipeline` returns it.
        self.functions: dict[str, int] = {}
        # What the shell forgets with a part it undoes: a value, an exported value, a function, a variable that
        # holds decoded data. `log` holds, for each change made inside an open part, the dict, the name and what
        # the name had before, so that the end of the part puts it back and a part that changes nothing costs
        # nothing. A string of `eval` and a sourced file write to the same list. `scoped` counts the open
        # substitutions, and is set in a code string that a part runs.
        self.log: list[tuple] = []
        self.scoped = 0
        # Shells differ on the last part of a pipeline: some undo it, some keep what it set. The dicts above
        # are the reading of the shells that undo it. Each of these holds the names that the shells which keep
        # it have otherwise, with what they have: a value, or _ABSENT. A use of a name takes both readings.
        self.kept_values: dict[str, object] = {}
        self.kept_maybe: dict[str, object] = {}
        self.kept_exported: dict[str, object] = {}
        self.kept_vars: dict[str, object] = {}
        self.kept_functions: dict[str, object] = {}
        # A `cd` in the body of a function counts where the function is called. For each function, the
        # commands of its body that change folder, each with the reading it counts in: 0 for both, 1 for the
        # shells that undo the last part of a pipeline, 2 for those that keep it. `bodies` holds, for each
        # body being read, the name, the folders to go back to and how long `log` was: while one is open, or
        # when `recording` says one is open around this code string, each change of folder goes to `log` too.
        self.moves: dict[str, tuple] = {}
        self.bodies: list[tuple] = []
        self.recording = False
        self.moved = [False]  # Some function changes folder: until then a call costs nothing more.
        self.calling: list[str] = []  # The functions whose calls are open.
        self.sources: dict[str, tuple] = {}  # By sourced file, its changes of folder.
        self.sourcing: tuple[str, ...] = (path,)  # The files being read for their `cd`, the outermost first.
        # For the script being read: the indices of its pipelines so far that wrote decoded data to their
        # output, and of those that wrote more than unpacked data. None until there is one.
        self.made: tuple[list[int], list[int]] | None = None
        # The groups, subshells and compound commands whose input is decoded data, by the lexer's number,
        # each with 2, or 1 when the data is only unpacked. 3 and 4 when the input is a redirect of the part:
        # 3 from a file that decoded data was written to, { sh; } < k, and 4 from a word that holds decoded data.
        self.inputs: dict[int, int] = {}
        # For a command that holds the redirects of a part, whether each word holds decoded data: worked out
        # where the part opens and used once more when the command comes up, so that no word is read twice.
        self.held: dict[Command, list[bool]] = {}
        self.stdin = 0  # The text is the code of a shell whose input is decoded data: 2, or 1 when only unpacked.
        self.hits: list[tuple[int, str]] = []
        self.deps: list[EntryPoint] = []
        self.steps = 0

    def hit(self, command: Command) -> None:
        if len(self.hits) < _MAX_LINE_HITS:
            self.hits.append((self.text.count("\n", 0, command.start) + 1, "decode_exec"))

    def opaque_word(self, word: str, subs: list[Script]) -> bool:
        opaque = False
        kept = self.left, self.where, self.cwd, self.kept_where, self.kept_cwd  # A `cd` in a substitution ends with it.
        for script in subs:
            self.left = []
            mark = len(self.log)
            self.scoped += 1
            opaque |= self.script(script)
            self.scoped -= 1
            self.left, self.where, self.cwd, self.kept_where, self.kept_cwd = kept
            if len(self.log) > mark:
                self.rewind(mark)
        if self.vars and "$" in word:
            opaque |= any(match[1] in self.vars for match in _VARIABLE_USE.finditer(word))
        if self.kept_vars and "$" in word and not opaque:
            opaque = any(self.kept_vars.get(match[1]) is True for match in _VARIABLE_USE.finditer(word))
        return opaque

    def values_of(self, word: str) -> list[str] | None:
        """The word with each value that earlier assignments may have given its variables. `$` stands for a
        value the reader cannot name. None when the word has no variable, or too many values."""
        uses = list(_SHELL_USE.finditer(word))
        choices = []
        for use in uses:
            name = use[1] or use[2]
            known = self.trusted is None or name in self.trusted
            simple = use[3] in ("-", "=") or use[0] in ("$" + name, "${" + name + "}")
            got = {self.values[name], *self.maybe.get(name, ())} if known and simple and name in self.values else {"$"}
            if (self.kept_values or self.kept_maybe) and known and simple and (
                    name in self.kept_values or name in self.kept_maybe):
                value, more = _kept(self.values, self.kept_values, name), _kept(self.maybe, self.kept_maybe, name)
                got |= {"$"} if value is _ABSENT else {value, *(() if more is _ABSENT else more)}
            choices.append(sorted(got))
        if not uses or math.prod(map(len, choices)) > _MAX_VALUES:
            return None
        return [_SHELL_USE.sub(lambda use, values=iter(chosen): next(values), word)
                for chosen in itertools.product(*choices)]

    def valued(self, words: list[str], skip: int) -> Iterator[Invocation | None]:
        """The command with each value that earlier assignments may have given the variables in its name.
        None stands for a value the reader cannot name."""
        for name in self.values_of(words[skip]) or [None]:
            yield None if name is None or "$" in name or "\0" in name else invocation(name.split() + words[skip + 1:])

    def readings(self, word: str) -> list[str]:
        """A word that names a file, as written and with each known value of its variables."""
        if "$" not in word:
            return [word]
        return [word] + [name for name in self.values_of(word) or () if "$" not in name and not _SPACE.search(name)]

    def assign(self, name: str, value: str, command: Command) -> None:
        values, maybe = self.values, self.maybe
        if name not in values and len(values) >= 4096:
            return
        sure = not (command.unsure or self.skippable)
        other = None  # What the shells that keep a last part may hold besides, when they have the name otherwise.
        if (self.kept_values or self.kept_maybe) and (name in self.kept_values or name in self.kept_maybe):
            old, other = _kept(values, self.kept_values, name), _kept(maybe, self.kept_maybe, name)
            other = set() if sure or other is _ABSENT else set(other)
            if not sure and old is not _ABSENT:
                other.add(old if len(other) < _MAX_VALUES else "$")
            if name in self.kept_values:
                self.drop(self.kept_values, name, command)
        if sure:
            if name in maybe:
                self.drop(maybe, name, command)
        elif name in values:
            kept = set(maybe.get(name, ()))  # A set of its own: the one before may come back.
            kept.add(values[name] if len(kept) < _MAX_VALUES else "$")  # Too many to follow: unknown.
            self.put(maybe, name, kept, command)
        self.put(values, name, value, command)
        if other is not None:
            if other == maybe.get(name, set()):
                if name in self.kept_maybe:
                    self.drop(self.kept_maybe, name, command)
            else:
                self.put(self.kept_maybe, name, other or _ABSENT, command)

    def put(self, holder: dict, name: str, value, command: Command | None) -> None:
        """Set a name the shell forgets at the end of a part it undoes. Without a command: in a part or not."""
        if self.left or self.parts or self.scoped or command is not None and command.own:
            self.log.append((holder, name, holder.get(name, _UNSET)))
        holder[name] = value

    def drop(self, holder: dict, name: str, command: Command | None) -> None:
        if self.left or self.parts or self.scoped or command is not None and command.own:
            self.log.append((holder, name, holder[name]))
        del holder[name]

    def rewind(self, mark: int) -> None:
        """A part the shell undoes ended: what it set is as it was when `log` was this long."""
        log = self.log
        while len(log) > mark:
            holder, name, old = log.pop()
            if holder is not None:
                if old is _UNSET:
                    holder.pop(name, None)
                else:
                    holder[name] = old

    def keep(self, mark: int) -> None:
        """The last part of a pipeline ended, which some shells undo and some keep. What it set since `log`
        was this long is undone, and stays in the reading of the shells that keep the part. A change of
        folder in a function counts in that reading alone."""
        pairs = ((self.values, self.kept_values), (self.maybe, self.kept_maybe), (self.vars, self.kept_vars),
                 (self.exported, self.kept_exported), (self.functions, self.kept_functions))
        holders = {id(holder): pair for pair in pairs for holder in pair}
        after: dict[tuple[int, str], tuple] = {}
        moves, defined = [], {}
        for holder, name, world in self.log[mark:]:
            if holder is None:
                if world != 1:
                    moves.append((None, name, 2))
            elif holder is self.moves:
                defined[name] = _only(holder.get(name, ()), 2)
            elif (pair := holders.get(id(holder))) is not None:
                after[id(pair[0]), name] = *pair, name, _kept(*pair, name)
        self.rewind(mark)
        for holder, over, name, new in after.values():
            if new is holder.get(name, _ABSENT) or new == holder.get(name, _ABSENT):
                if name in over:
                    self.drop(over, name, None)
            else:
                self.put(over, name, new, None)
        for name, new in defined.items():
            self.put(self.moves, name, (*_only(self.moves.get(name, ()), 1), *new), None)
        if self.bodies or self.recording:
            self.log += moves

    def both(self, holder: dict, over: dict, name: str, value, command: Command | None) -> None:
        """Set a name in both readings."""
        if over and name in over:
            self.drop(over, name, command)
        self.put(holder, name, value, command)

    def export(self, name: str, command: Command) -> None:
        """`export NAME`: each reading exports the value it has for the variable."""
        if name in self.values:
            self.put(self.exported, name, self.values[name], command)
        if self.kept_values or self.kept_exported:
            new = _kept(self.values, self.kept_values, name)
            if new is _ABSENT:
                new = _kept(self.exported, self.kept_exported, name)
            if new is _ABSENT or new == self.exported.get(name, _ABSENT):
                if name in self.kept_exported:
                    self.drop(self.kept_exported, name, command)
            else:
                self.put(self.kept_exported, name, new, command)

    def named(self, word: str, subs: list[Script]) -> list[str]:
        bases = (self.where,) if self.kept_where == self.where else (self.where, self.kept_where)
        return ["\1" + path for base in bases if (path := _reach(base, word, subs)) is not None]

    def written(self, word: str, subs: list[Script]) -> bool:
        """Decoded data was written to the file this word names: the same word as written, in any folder,
        or another word for the same path."""
        return bool(self.files) and any(_file(each) in self.files
                                        or any(name in self.files for name in self.named(each, subs))
                                        for each in self.readings(word))

    def wrote(self, word: str, subs: list[Script], copy: bool = False) -> None:
        if not copy:
            self.files.add(_file(word))
        for each in self.readings(word):
            for name in (_file(each), *self.named(each, subs)):
                if name not in self.files and self.added[0] + len(name) + 64 <= _MAX_NAMES:
                    self.added[0] += len(name) + 64
                    self.files.add(name)

    def change(self, found: Invocation, command: Command, base: str | None) -> str | None:
        """A `cd`, `pushd` or `popd`: the folder the shell is in after it, when it was in `base`."""
        rest = [i for i in range(found.skip + 1, len(command.words))
                if command.words[i] not in ("--", "-P", "-L", "-e", "-@")]
        if found.program == "cd" and not rest:
            return "~"
        if rest and found.program != "popd" and command.words[rest[0]] not in ("-", ""):
            word, subs = command.words[rest[0]], command.subs[rest[0]]
            where = _reach(base, word, subs)
            if where is None and (known := self.values_of(word)) and len(known) == 1:
                # cd $DIR after DIR=d. With more than one value for the word, the folder is not named.
                if known[0] and "$" not in known[0] and not _SPACE.search(known[0]):
                    where = _reach(base, known[0], subs)
            return where
        return None

    def search(self, words: list[str]) -> None:
        """The search paths of these words, from the folder a `cd` in the last part of a pipeline was kept in."""
        found = _search_paths(words, self.kept_cwd, self.home, self.ctx)
        if found:
            first = _search_paths(words, self.cwd, self.home, self.ctx)
            self.deps.extend(entry for entry in found if entry not in first)

    def script(self, script: Script) -> bool:
        """Analyse each pipeline. True when one of them writes decoded data to its output."""
        produced = False
        kept = self.made
        if kept is not None:
            self.made = None
        for index, pipeline in enumerate(script):
            self.steps += 1
            if not self.steps & 255:
                self.ctx.clock.check()
            wrote = self.pipeline(pipeline)
            if wrote:
                produced = True
                if self.made is None:
                    self.made = ([], [])
                self.made[0].append(index)
                if wrote > 1:
                    self.made[1].append(index)
        self.made = kept
        return produced

    def group(self, start: int) -> int:
        """What the pipelines of this script from `start` on wrote to their output, as `pipeline` returns it:
        the output of a group, a subshell or a compound command that starts there and ends here."""
        if self.made is None:
            return 0
        some, text = self.made
        return 2 if text and text[-1] >= start else 1 if some and some[-1] >= start else 0

    def inline(self, language: str | None, code: str, command: Command) -> None:
        if language is None:
            return
        result = self.ctx.inline(language, code, self.path)
        if any(kind in ("decode_exec", "opaque_file_exec") for _, kind in result.hits):
            self.hit(command)
        self.deps.extend(result.deps)

    def pipeline(self, pipeline: list[Command]) -> int:
        """Analyse one pipeline. 2 when it writes decoded data to its output, 1 when that data only comes
        from programs that unpack, and 0 when it writes none of its own."""
        source = packed = False  # Decoded data comes down the pipe, and only from programs that unpack.
        own = False  # A command of this pipeline put it there: not only the input of the shell.
        previous: Invocation | None = None
        ends = 0  # Parts that end with the command before this one: see Command.scope.
        undo = None  # The folders before a `cd` that is a part of its own, and Command.own.
        for command in pipeline:
            words = command.words
            mark = command.mark
            if undo is not None:
                undo = self.undone(undo)
            if ends:
                self.back(ends)
                ends = 0
            if self.ctx.clock.left < 0:  # Here and not once a pipeline: one pipeline can be most of a file.
                raise WorkLimit
            self.ctx.clock.left -= (_FOLLOWED_WORK + _WORD_WORK * len(words) + _REDIRECT_WORK * len(command.redirects)
                                    + (_PART_WORK if mark is not None else 0))
            depth, group = command.group
            while len(self.left) > depth or self.left and len(self.left) == depth and self.left[-1][0] != group:
                # A subshell ended, and its `cd` and what it set with it.
                _, self.where, self.cwd, self.kept_where, self.kept_cwd, logged = self.left.pop()
                if len(self.log) > logged:
                    self.rewind(logged)
            given = 0  # 3 or 4: the command reads decoded data through a redirect of the part it stands in.
            if mark is None:
                if self.stdin and command is pipeline[0]:  # It reads the input of its code string.
                    source, packed = True, self.stdin == 1
            else:
                body, defines, inlet, opens, feeds = mark
                if body is not None:
                    wrote = self.group(body)
                    if defines:
                        if defines in self.functions or len(self.functions) < 4096:
                            self.both(self.functions, self.kept_functions, defines, wrote, None)
                        self.defined(defines, bool(words))
                        # A definition writes nothing: the body does not count for a group around it.
                        for made in self.made or ():
                            while made and made[-1] >= body:
                                made.pop()
                    elif wrote:  # { D; } | sh, (D) | sh, if ...; fi | sh: the part's output is this command's.
                        packed = wrote == 1 and (packed or not source)
                        source = own = True
                        if not words:  # (D) > k
                            self.redirected(command)
                elif command is pipeline[0] and (
                        piped := self.stdin if inlet is None else self.inputs.get(inlet, 0)):
                    # P { cd d; sh; }, P ( cd d; sh ): the first command of a pipeline reads the input of the
                    # part it stands in. K { :; sh; } < k: it reads the file as with a redirect of its own.
                    if piped > 2:
                        given = piped
                    else:
                        source, packed = True, piped == 1
                if opens:
                    level = given or (0 if not source else 1 if packed else 2)
                    for part in opens:  # The outermost first: an inner part has the input of the outer one.
                        if feeds and (holder := feeds.get(part)) is not None and (kind := self.reads(holder)):
                            level = given = kind
                        if level and len(self.inputs) < 65536:
                            self.inputs[part] = level
            while len(self.left) < depth:
                self.left.append((group, self.where, self.cwd, self.kept_where, self.kept_cwd, len(self.log)))
            if command.scope is not None:
                enters, ends, last = command.scope
                self.parts += [(len(self.left), self.where, self.cwd, self.kept_where, self.kept_cwd,
                                len(self.log))] * enters
                if last:
                    ends = -ends
            if command.function:  # The body of a function starts: its `cd` counts where the function is called.
                self.bodies.append((command.function, self.where, self.cwd, self.kept_where, self.kept_cwd,
                                    len(self.log)))
            opaque = [self.opaque_word(word, subs) for word, subs in zip(words, command.subs)]
            if self.held and (tainted := self.held.pop(command, None)) is not None:
                redirects = [(operator, word, each) for (operator, word, _), each in zip(command.redirects, tainted)]
            else:
                redirects = [(operator, word, self.opaque_word(word, subs))
                             for operator, word, subs in command.redirects]
            found = invocation(words)
            self.deps.extend(_search_paths(words[:found.skip] if found else words, self.cwd, self.home, self.ctx))
            if self.kept_cwd != self.cwd:
                self.search(words[:found.skip] if found else words)
            if words[:1] == ["for"] and len(words) > 1 and _ENVIRONMENT.match(words[1] + "="):
                # for X in cat sh: X may hold each word, or what it held before when the list is empty.
                for word in words[3:] if words[2:3] == ["in"] else ["$@"]:
                    self.assign(words[1], word, command)
            if found is None:
                # Only assignments: a variable keeps decoded data when its value does.
                if command.own:
                    undo = command.own, self.where, self.cwd, self.kept_where, self.kept_cwd, len(self.log)
                for word, tainted in zip(words, opaque):
                    name = word.split("=", 1)[0].rstrip("+")
                    self.holds(name, tainted, command)
                    if _ENVIRONMENT.match(word):
                        self.assign(name, word.split("=", 1)[1], command)
                        if name in self.exported:
                            self.both(self.exported, self.kept_exported, name, self.values[name], command)
                        elif name in self.kept_exported:
                            self.put(self.kept_exported, name, self.values[name], command)
                previous = None
                continue
            program, language = found.program, found.language
            if words[found.skip] == "\0" and opaque[found.skip] and "env" not in map(_launcher, words[:found.skip]):
                # $(D) as the command: the shell runs the decoded text as a command line. After `env` the
                # text is more often a list of variables: env $(D | xargs) app.
                self.hit(command)
            if program in ("export", "local", "declare", "readonly", "typeset"):
                if command.own:
                    undo = command.own, self.where, self.cwd, self.kept_where, self.kept_cwd, len(self.log)
                self.deps.extend(_search_paths(words[found.skip + 1:], self.cwd, self.home, self.ctx))
                if self.kept_cwd != self.cwd:
                    self.search(words[found.skip + 1:])
                for word, tainted in zip(words[found.skip + 1:], opaque[found.skip + 1:]):
                    if "=" in word and tainted:
                        self.holds(word.split("=", 1)[0], True, command)
                    if _ENVIRONMENT.match(word):
                        self.assign(*word.split("=", 1), command)
                    if program == "export" and len(self.exported) < 4096:
                        if _ENVIRONMENT.match(word):
                            self.both(self.exported, self.kept_exported, *word.split("=", 1), command)
                        elif word in self.values or word in self.kept_values:
                            self.export(word, command)
                previous = None
                continue
            moves = None
            if command.function != "" and program not in ("cd", "pushd", "popd") and _FUNCTION_NAME.fullmatch(
                    name := words[found.skip]):
                if self.bodies or self.recording:
                    # A call in a body or a sourced file: what it calls is looked up when the body runs.
                    self.log.append((None, name, 0))
                if self.moved[0]:
                    moves = self.moves.get(name)
            if command.own and (program in ("cd", "pushd", "popd", "eval", "source", ".") or moves):
                undo = command.own, self.where, self.cwd, self.kept_where, self.kept_cwd, len(self.log)
            if program in ("cd", "pushd") and len(words) > found.skip + 1:
                target = words[found.skip + 1]
                relative = re.sub(r"^(?:\0|\$\{?\w+\}?)(?:/|$)", "", target)
                moved = []
                for cwd in dict.fromkeys((self.cwd, self.kept_cwd)):
                    cwd = posixpath.normpath(posixpath.join(self.home if relative != target else cwd, relative))
                    moved.append("" if cwd.startswith(("..", "/")) or cwd == "." else cwd)
                self.cwd, self.kept_cwd = moved[0], moved[-1]
            if program in ("cd", "pushd", "popd"):
                same = self.kept_where == self.where
                self.where = self.change(found, command, self.where)
                self.kept_where = self.where if same else self.change(found, command, self.kept_where)
                if self.bodies or self.recording:
                    self.log.append((None, (found, command), 0))
            elif moves:
                self.calling.append(words[found.skip])
                self.called(moves)
                self.calling.pop()
            cwd = self.cwd
            if found.chdir:  # Only this command runs there.
                cwd = posixpath.normpath(posixpath.join(cwd, found.chdir))
            self.ctx.clock.left -= len(cwd) >> _FOLDER_SHIFT  # A long folder makes each lookup from it long.
            folders = tuple(dict.fromkeys((cwd, self.home)))
            lookups = (folders,)
            entries = command_entries(words, folders, self.ctx, bare=self.bare, found=found, exported=self.exported)
            if self.kept_cwd != self.cwd:
                # After a pipeline whose last part changed folder: the command may run in that folder too.
                cwd = self.kept_cwd
                if found.chdir:
                    cwd = posixpath.normpath(posixpath.join(cwd, found.chdir))
                self.ctx.clock.left -= len(cwd) >> _FOLDER_SHIFT
                lookups = (folders, tuple(dict.fromkeys((cwd, self.home))))
            if len(lookups) > 1 or self.kept_exported:
                # And with what the shells that keep such a part have exported.
                exported = self.exported
                if self.kept_exported:
                    exported = {name: value for name, value in {**exported, **self.kept_exported}.items()
                                if value is not _ABSENT}
                entries += [entry for entry in command_entries(words, lookups[-1], self.ctx, bare=self.bare,
                                                               found=found, exported=exported) if entry not in entries]
            self.deps.extend(entries)
            args = range(found.skip + 1, len(words))
            read = given == 3 or any(
                operator == "<" and self.written(word, subs) for operator, word, subs in command.redirects)
            fed = source or read or given or any(tainted for operator, _, tainted in redirects if operator in ("<<<", "<"))
            runs_stdin = _runs_stdin(found)
            if "$" in words[found.skip] or fed and any("$" in word for word in words):
                self.again = True
            # Decoded data piped to a program whose name a command substitution works out: | $(echo sh).
            if runs_stdin or "\0" in words[found.skip].rsplit("/", 1)[-1]:
                if fed:
                    self.hit(command)
                elif command.heredoc and not source:
                    self.inline(language, command.heredoc, command)
                if previous is not None and previous.program == "cat" and language:
                    for word in previous.words[previous.skip + 1:]:
                        for path in dict.fromkeys(self.ctx.bundled(word, *each) for each in lookups):
                            if path:
                                self.deps.append(EntryPoint(path, language))
                for operator, word, _ in redirects:
                    if operator == "<" and language:
                        for path in dict.fromkeys(self.ctx.bundled(word, *each) for each in lookups):
                            if path:
                                self.deps.append(EntryPoint(path, language))
            elif fed and _VARIABLE_NAME.search(name := words[found.skip].rsplit("/", 1)[-1]):
                named = list(self.valued(words, found.skip))
                if any(each is not None and _runs_stdin(each) for each in named):
                    self.hit(command)  # X=sh on an earlier line, then P | $X: the command a value names.
                elif None in named:
                    # P | $TOOL, where nothing the scan read sets TOOL. With nothing after it but options, text
                    # that was decoded is what the program runs or reads. A word after it is more often a
                    # subcommand, and unpacked data with any argument is more often an archive. ${PAGER:-cat}
                    # shows the data unless something outside the skill sets PAGER.
                    given = words[found.skip + 1:]
                    use = _SHELL_USE.fullmatch(name)
                    shown = use is not None and use[3] in ("-", "=") and _launcher(use[4]) in _READERS
                    alone = not shown and (not given or (
                        not (source and packed) and all(word.startswith("-") for word in given)))
                    self.unnamed = max(self.unnamed, 2 if alone else 1)
            if found.code is not None:
                code = words[found.code]
                if found.encoded or opaque[found.code]:
                    self.hit(command)
                elif fed and found.replace and found.replace in code and (
                        command_verdict([part for text in code.split(found.replace)
                                         for part in ((None, DECODED), (text, 0))][1:])
                        if language == "shell" else code.strip() == found.replace):
                    self.hit(command)  # P | xargs -I{} sh -c '{}': a decoded item is the code, or a command in it.
                elif language == "shell":
                    # The lexer gives '$X', "$X" and "\$X" as the same word, so a variable in the string is one
                    # whose value the reader may not know. The rest of the string is still the code.
                    piped = 0 if found.xargs or not fed else 1 if source and packed else 2
                    self.nested(code, command, child=True, stdin=piped)
                elif "\0" not in code:
                    self.inline(language, code, command)
            elif found.flagged and found.xargs and fed:
                self.hit(command)  # P | xargs sh -c: xargs gives the decoded text as the code.
            elif program == "eval":
                if any(opaque[i] for i in args):
                    self.hit(command)
                else:
                    # eval 'sh' reads the input of the pipe. With a substitution, the scan cannot say who reads it.
                    code = " ".join(words[i] for i in args)
                    self.nested(code, command, stdin=0 if not fed or "\0" in code else 1 if source and packed else 2)
            elif program in _SOURCE:
                self.sourced(found, command, lookups, entries)
            # The file a command runs: an interpreter's script, a sourced file, or the program itself.
            target = found.operand if language else (found.skip + 1 if program in _SOURCE else found.skip)
            if target is not None and target < len(words):
                substituted = opaque[target] and words[target].startswith("\0") and (language or program in _SOURCE)
                if self.written(words[target], command.subs[target]) or substituted:
                    self.hit(command)
            decodes = is_decoder(found)
            # f() { D; }; f | sh: the first command of a pipeline calls a function that writes decoded data.
            if self.kept_functions and command is pipeline[0] and (
                    called := self.kept_functions.get(words[found.skip], 0)) is not _ABSENT and called:
                # In the shells that keep a last part, the function writes it: the higher of the two readings.
                called = max(called, self.functions.get(words[found.skip], 0))
                packed, source, own = called == 1 and not source, True, True
            elif self.functions and command is pipeline[0] and (called := self.functions.get(words[found.skip], 0)):
                packed, source, own = called == 1 and not source, True, True
            copied: tuple[list, tuple | None, bool] = ([], None, False)
            if program in _COPIERS and self.files:
                copied = _copies(found, command.subs)
            # cat < k and dd < k print the file, and so does dd if=k with no of=.
            printed = read and (program == "dd" and not any(words[i].startswith("if=") for i in args)
                                or program == "cat" and all(words[i].startswith("-") for i in args))
            printed = printed or program == "dd" and any(self.written(*each) for each in copied[0])
            if decodes or printed and (program == "cat" or copied[1] is None) or (
                    program in _PRINTERS and (any(opaque[i] for i in args)
                                              or any(self.written(words[i], command.subs[i]) for i in args))):
                packed = decodes and program in _UNPACKERS and (packed or not source)
                source = own = True
            if decodes:
                for i in args:
                    if words[i] in ("-o", "--output", "-out") and i + 1 < len(words):
                        self.wrote(words[i + 1], command.subs[i + 1])
            if source:
                self.redirected(command)
            if program == "tee" and (source or read):  # tee j < k is a copy too.
                for i in args:
                    if not words[i].startswith("-"):
                        self.wrote(words[i], command.subs[i], copy=not source)
            if copied[1] is not None:
                # A copy of a written file is a written file. The old name of a moved file stays one.
                sources, target, into = copied
                if program == "dd" and printed and not sources:  # dd < k of=j
                    self.wrote(*target, copy=True)
                for word, subs in sources:
                    if len(target[0]) + len(word) < _MAX_NAME and self.written(word, subs):
                        if not into:
                            self.wrote(*target, copy=True)
                        if into or program != "dd":  # mv k bin: bin/k when bin is a folder.
                            self.wrote(posixpath.join(target[0], posixpath.basename(word)), target[1], copy=True)
            previous = found
        if undo is not None:
            self.undone(undo)
        if ends:
            self.back(ends)
        return 0 if not own else 1 if packed else 2

    def undone(self, undo: tuple) -> None:
        """A command that is a part of a pipeline, or in the background, changed folder: the folder is the one
        before it. Of the last part of a pipeline, the `cd` stays in the kept folders."""
        if undo[0] == 2:
            self.where, self.cwd = undo[1:3]
            if len(self.log) > undo[5]:
                self.keep(undo[5])
        else:
            self.where, self.cwd, self.kept_where, self.kept_cwd = undo[1:5]
            if len(self.log) > undo[5]:
                self.rewind(undo[5])

    def back(self, count: int) -> None:
        """This many parts of a pipeline or lists in the background ended: the folder is the one before the
        outermost of them, and the subshells opened inside are over. A count below zero says the innermost
        is the last part of its pipeline: when nothing around it ends too, its `cd` stays in the kept folders."""
        if count == -1:
            depth, self.where, self.cwd, _, _, logged = self.parts.pop()
            if len(self.left) > depth:  # A subshell inside is undone in every shell.
                self.rewind(self.left[depth][5])
                del self.left[depth:]
            if len(self.log) > logged:
                self.keep(logged)
            return
        depth, self.where, self.cwd, self.kept_where, self.kept_cwd, logged = self.parts[count := -abs(count)]
        del self.parts[count:]
        del self.left[depth:]
        if len(self.log) > logged:
            self.rewind(logged)

    def holds(self, name: str, decoded: bool, command: Command) -> None:
        """The variable holds decoded data from here on, or no longer, in both readings."""
        if self.kept_vars and name in self.kept_vars:
            self.drop(self.kept_vars, name, command)
        if decoded:
            if name not in self.vars:
                self.put(self.vars, name, True, command)
        elif name in self.vars:
            self.drop(self.vars, name, command)

    def defined(self, name: str, braced: bool) -> None:
        """The definition of a function ended. The folder is the one before its body, and the commands of
        the body that changed it are kept for the calls. A body that is a subshell changes none."""
        moves: tuple = ()
        while braced and self.bodies:
            body, *folders, mark = self.bodies.pop()
            if body == name:
                found = [(pair, world) for holder, pair, world in self.log[mark:] if holder is None]
                if found:
                    self.log[mark:] = [entry for entry in self.log[mark:] if entry[0] is not None]
                    moves = _summary(found)
                self.where, self.cwd, self.kept_where, self.kept_cwd = folders
                break
        if moves or name in self.moves:
            self.put(self.moves, name, moves, None)
            if any(type(pair) is not str for pair, _ in moves):
                self.moved[0] = True

    def called(self, moves: tuple, only: int = 0) -> None:
        """A call of a function whose body changes folder: each such command of the body, from the folder
        the shell is in now, and each function the body calls, as it is defined now. `only` is the reading
        the call counts in: 1 for the shells that undo the last part of a pipeline, 2 for those that keep it."""
        clock = self.ctx.clock
        for pair, world in moves:
            if only:
                if world and world != only:
                    continue
                world = only
            if pair is None or len(self.calling) > _MAX_CALLS:
                raise WorkLimit
            if type(pair) is str:
                clock.left -= _FOLLOWED_WORK
                inner = self.moves.get(pair)
                if inner and pair not in self.calling:  # A function that calls itself moves once.
                    self.calling.append(pair)
                    self.called(inner, world)
                    self.calling.pop()
                continue
            found, command = pair
            # The work of a change of folder that is run again: more than that of a part the reader passes.
            clock.left -= 3 * _PART_WORK + (len(self.cwd) + len(self.kept_cwd) >> _FOLDER_SHIFT)
            if clock.left < 0:
                raise WorkLimit
            words = command.words
            if found.program != "popd" and len(words) > found.skip + 1:
                target = words[found.skip + 1]
                relative = re.sub(r"^(?:\0|\$\{?\w+\}?)(?:/|$)", "", target)
                for kept in (0, 1):
                    if world != 2 - kept:
                        cwd = self.kept_cwd if kept else self.cwd
                        cwd = posixpath.normpath(posixpath.join(self.home if relative != target else cwd, relative))
                        cwd = "" if cwd.startswith(("..", "/")) or cwd == "." else cwd
                        if kept:
                            self.kept_cwd = cwd
                        else:
                            self.cwd = cwd
            if world != 2:
                self.where = self.change(found, command, self.where)
            if world != 1:
                self.kept_where = self.change(found, command, self.kept_where)

    def sourced(self, found: Invocation, command: Command, lookups: tuple, entries: list[EntryPoint]) -> None:
        """`. file`: the commands of the file run in this shell, so a `cd` in it moves the shell for the
        commands after. Only the folder is taken from it here. What the file itself does is found where the
        file is read as the script this command runs."""
        if self.nesting >= _MAX_NESTING:
            return
        ctx = self.ctx
        # The file as the command's entry names it, and from each folder when there are two.
        paths = [next((entry.file for entry in entries if entry.language == "shell"), None)]
        if paths[0] and len(lookups) > 1:
            word = next(word for word in command.words[found.skip + 1:] if not word.startswith("-"))
            paths = [ctx.bundled(word, *folders) for folders in lookups]
        for path in dict.fromkeys(paths):
            text = ctx.read(path) if path else None
            if not text or path in self.sourcing:
                continue
            # After a pipeline whose last part changed folder, the word may name one file in each folder.
            world = 0 if paths.count(path) == len(paths) else 1 + paths.index(path)
            recording = bool(self.bodies or self.recording)
            if (moves := self.sources.get(path)) is not None:
                # Sourced before: the file is read once, and its changes of folder are run again from here.
                if recording:
                    self.log += [(None, pair, world or each) for pair, each in moves if not world or each in (0, world)]
                self.calling.append(path)
                self.called(moves, world)
                self.calling.pop()
                continue
            if len(text) > _MAX_SOURCED or not (self.moved[0] or _MOVES.search(text)):
                self.sources[path] = ()
                continue
            ctx.clock.left -= _INNER_WORK + len(self.files)
            inner = _Flow(path, text, ctx, self.home, self.nesting + 1, self.bare)
            inner.cwd, inner.where, inner.kept_cwd, inner.kept_where = (
                self.cwd, self.where, self.kept_cwd, self.kept_where)
            inner.values, inner.exported, inner.vars = dict(self.values), dict(self.exported), dict(self.vars)
            inner.maybe, inner.functions = dict(self.maybe), dict(self.functions)
            inner.kept_values, inner.kept_maybe = dict(self.kept_values), dict(self.kept_maybe)
            inner.kept_exported, inner.kept_vars = dict(self.kept_exported), dict(self.kept_vars)
            inner.kept_functions = dict(self.kept_functions)
            inner.files, inner.added = set(self.files), [self.added[0]]
            inner.trusted, inner.skippable = self.trusted, self.skippable or command.unsure
            inner.moves, inner.log, inner.recording = self.moves, self.log, True
            inner.moved, inner.calling, inner.sources = self.moved, self.calling, self.sources
            inner.sourcing = (*self.sourcing, path)
            inner.scoped = 1 if self.left or self.parts or self.scoped or command.own else 0
            mark, long, data = len(self.log), ctx.long_path, len(ctx.unread_data)
            inner.script(parse_shell(text.replace("\r\n", "\n").replace("\r", "\n"), ctx.clock))
            ctx.long_path = long
            del ctx.unread_data[data:]
            folders = inner.finish()
            if world != 2:
                self.where, self.cwd = folders[:2]
            if world != 1:
                self.kept_where, self.kept_cwd = folders[2:]
            # The changes of folder the file made, for the next time it is sourced.
            self.sources[path] = _summary([entry[1:] for entry in self.log[mark:] if entry[0] is None])
            if not recording:
                self.log[mark:] = [entry for entry in self.log[mark:] if entry[0] is not None]
            elif world:
                self.log[mark:] = [entry if entry[0] is not None else (None, entry[1], world)
                                   for entry in self.log[mark:] if entry[0] is not None or entry[2] in (0, world)]

    def finish(self) -> tuple:
        """The folders this code string leaves its shell in. A subshell still open at its end is over."""
        if self.left:
            _, self.where, self.cwd, self.kept_where, self.kept_cwd, logged = self.left[0]
            if len(self.log) > logged:
                self.rewind(logged)
        return self.where, self.cwd, self.kept_where, self.kept_cwd

    def reads(self, holder: Command) -> int:
        """A redirect of a group, a subshell or a compound command gives it decoded data as input: 3 from a
        file that decoded data was written to, 4 from a word that holds decoded data, or 0."""
        kind = 0
        tainted = self.held[holder] = [self.opaque_word(word, subs) for _, word, subs in holder.redirects]
        for (operator, word, subs), each in zip(holder.redirects, tainted):
            if operator == "<" and self.written(word, subs):
                return 3
            if each and operator in ("<<<", "<"):
                kind = 4
        return kind

    def redirected(self, command: Command) -> None:
        """The command writes decoded data to its output: the files that output is redirected to."""
        for operator, word, subs in command.redirects:
            if operator in (">", ">>", ">|") and word and not word.startswith("/dev/"):
                self.wrote(word, subs)

    def nested(self, code: str, command: Command, child: bool = False, stdin: int = 0) -> None:
        """A literal `sh -c` or `eval` string is more shell, analysed with the same variables. A `child` is
        a shell of its own: what it assigns is gone when it ends. `stdin` says that decoded data is the input
        of the command, which each command of the string reads unless a pipe gives it another."""
        if self.nesting >= _MAX_NESTING or not code.strip():
            return
        self.ctx.clock.left -= _INNER_WORK
        inner = _Flow(self.path, code, self.ctx, self.home, self.nesting + 1, self.bare)
        inner.cwd, inner.vars, inner.files = self.cwd, self.vars, self.files
        inner.where, inner.added, inner.stdin = self.where, self.added, stdin
        inner.kept_where, inner.kept_cwd = self.kept_where, self.kept_cwd
        inner.values, inner.exported, inner.unnamed = self.values, self.exported, self.unnamed
        inner.trusted, inner.maybe, inner.skippable = self.trusted, self.maybe, self.skippable or command.unsure
        inner.kept_values, inner.kept_maybe, inner.kept_vars = self.kept_values, self.kept_maybe, self.kept_vars
        inner.kept_exported, inner.log = self.kept_exported, self.log
        inner.scoped = 1 if self.left or self.parts or self.scoped or command.own else 0
        if child:  # It certainly runs its own assignments.
            inner.values, inner.skippable = dict(self.values), False
            inner.maybe = dict(self.maybe)
            inner.kept_values, inner.kept_maybe = dict(self.kept_values), dict(self.kept_maybe)
        else:  # A shell of its own does not have the functions of this one.
            inner.functions, inner.kept_functions, inner.moves = self.functions, self.kept_functions, self.moves
            inner.sourcing = self.sourcing
            inner.recording = bool(self.bodies or self.recording)
            inner.moved, inner.calling, inner.sources = self.moved, self.calling, self.sources
        inner.script(parse_shell(code, self.ctx.clock, bool(stdin)))
        folders = inner.finish()
        if not child:  # An `eval` that changes folder changes it for this shell.
            self.where, self.cwd, self.kept_where, self.kept_cwd = folders
        self.unnamed, self.again = inner.unnamed, self.again or inner.again
        if inner.hits:
            self.hit(command)
        self.deps.extend(inner.deps)


def _kept(holder: dict, over: dict, name: str):
    """What the shells that keep a last part have for the name, or _ABSENT."""
    return over[name] if name in over else holder.get(name, _ABSENT)


def _summary(found: list) -> tuple:
    """The changes of folder and the calls of a body, or a change to a folder the reader cannot name when
    the body changes folder too often."""
    return tuple(found) if sum(type(pair) is not str for pair, _ in found) <= _MAX_MOVES else _LOST


def _only(moves: tuple, world: int) -> tuple:
    """The changes of folder that count in one reading, as changes of that reading alone."""
    return tuple((pair, world) for pair, each in moves if each in (0, world))


_LOST = ((None, 0),)  # In place of the changes of folder of a body that has too many.


def _file(word: str) -> str:
    """k, ./k and ././k name one file."""
    while word.startswith("./"):
        word = word[2:].lstrip("/")
    return word


def _reach(base: str | None, word: str, subs: list[Script]) -> str | None:
    """The path a word names from the folder `base`: relative to the folder the shell started in, or from /
    or ~. `$PWD`, `${PWD}` and `$(pwd)` are `base`, and `$HOME` is ~. None when the reader cannot name it:
    another variable or a substitution in the word, a folder above ~, or a relative word when `base` is None."""
    if word.startswith("\0") and len(subs) == 1 and [[c.words for c in p] for p in subs[0]] == [[["pwd"]]]:
        word = "$PWD" + word[1:]
    if word.startswith("/"):
        base = "/"
    elif anchor := _ANCHOR.match(word):
        word = word[anchor.end():].lstrip("/")
        if (anchor[1] or anchor[2]) in (None, "HOME"):
            base = "~"
        elif (anchor[1] or anchor[2]) != "PWD":
            return None
    if base is None or "$" in word or "\0" in word or len(base) + len(word) > MAX_PATH:
        return None
    path = posixpath.normpath(posixpath.join(base, word))
    if base.startswith("~") and path.split("/", 1)[0] != "~":
        return None
    return "/" + path.lstrip("/") if base.startswith("/") else path


def _copies(found: Invocation, subs: list[list[Script]]) -> tuple[list[tuple[str, list[Script]]],
                                                                  tuple[str, list[Script]] | None, bool]:
    """The words a copying command reads, the word it writes, and whether that word is a folder for certain."""
    rest = list(zip(found.words, subs))[found.skip + 1:]
    if found.program == "dd":
        named = {word[:3]: (word[3:], sub) for word, sub in rest}
        return [named["if="]] if "if=" in named else [], named.get("of="), False
    valued, plain, folder, i = _COPIERS[found.program], [], None, 0
    while i < len(rest):
        word, following = rest[i][0], rest[i + 1] if i + 1 < len(rest) else None
        if word == "--":
            plain += rest[i + 1:]
            break
        if word.startswith("--"):
            if word.startswith("--target-directory="):
                folder = (word[19:], rest[i][1])
            elif word == "--target-directory":
                folder, i = following, i + 1
            elif word == "--directory" and found.program == "install":
                return [], None, False
            else:
                i += word in _COPY_LONG
        elif word.startswith("-") and len(word) > 1:
            option = next((n for n, letter in enumerate(word) if n and letter in valued), None)
            if found.program == "install" and "d" in word[:option]:
                return [], None, False  # install -d makes folders.
            if option is not None and word[option] == "t":  # -t bin, -tbin, -vt bin
                folder = (word[option + 1:], rest[i][1]) if word[option + 1:] else following
            i += option == len(word) - 1
        else:
            plain.append(rest[i])
        i += 1
    if folder is not None:
        return plain, folder, True
    if len(plain) < 2:
        return [], None, False
    return plain[:-1], plain[-1], len(plain) > 2 or plain[-1][0].endswith("/")


def _runs_stdin(found: Invocation) -> bool:
    """The command runs what it reads from its input."""
    words, program = found.words, found.program
    return (found.language is not None and found.code is None and found.operand is None and not found.xargs
            and found.module is None and program not in ("deno", "bun")) or (
        found.operand is not None and words[found.operand] == "/dev/stdin") or (
        program in _SOURCE and words[found.skip + 1:found.skip + 2] == ["/dev/stdin"]) or (
        re.match(r"\$\{?SHELL\b", words[found.skip]) is not None)


def analyse_shell(path: str, text: str, ctx: Context, folder: str | None = None, bare: bool = True) -> FileResult:
    """`bare` accepts a plain bundled path in command position as a file the command runs. The result is
    unread for the reason SHELL_SINK when decoded data is piped to a program that a variable names and
    nothing sets, and partly unread for SHELL_SINK_ARGUMENTS when that program gets arguments that make a
    script unlikely."""
    home = posixpath.dirname(path) if folder is None else folder
    flow = other = _Flow(path, text, ctx, home, bare=bare)
    try:
        flow.script(parse_shell(text, ctx.clock))
        hits = flow.hits
        if flow.again and (emptied := _without_unset(text, set())) != text:
            # Also as the shell runs it when nothing outside the skill sets the variables: P | $X sh is P | sh.
            # Only the flows of this reading count. The files it runs are those of the text as written.
            other = _Flow(path, emptied, ctx, home, bare=bare)
            other.script(parse_shell(emptied, ctx.clock))
            hits = list(dict.fromkeys(hits + other.hits))[:_MAX_LINE_HITS]
    except WorkLimit as limit:  # What was found before the limit still counts.
        limit.found = FileResult(hits=list(dict.fromkeys(flow.hits + other.hits))[:_MAX_LINE_HITS], deps=flow.deps)
        raise
    return FileResult(hits=hits, deps=flow.deps, unread=SHELL_SINK if flow.unnamed == 2 else "",
                      partial=[SHELL_SINK_ARGUMENTS] if flow.unnamed == 1 else [])


MAKE_NEWLINE = "\ufdd1"  # A newline inside a word of a make command line.
MAKE_ENV = "\ufdd2"      # Starts a line of a make entry that holds a variable of the command's environment.
_VARIABLE_NAME = re.compile(r"\$\{?[A-Za-z_]")
_QUIET_ASSIGNMENT = re.compile(r"^(?:\$\{\w+\})+(?=[A-Za-z_]\w*=)")
UNEVALUATED = "\ufdd0"  # Marks a word of a recipe that stands for a part of make the reader does not evaluate.


def _command_names(script: Script, ctx: Context, nesting: int = 0) -> Iterator[str]:
    """The name of each command in the script, also inside `sh -c`, `eval` and a substitution: the part of
    the word after its last slash."""
    for command in (command for pipeline in script for command in pipeline):
        # $(Q)CC=... before a command: a variable the Makefile does not set, then an assignment.
        words = [_QUIET_ASSIGNMENT.sub("", word) for word in command.words[:1]] + command.words[1:]
        found = invocation(words)
        if found is not None:
            yield words[found.skip].rsplit("/", 1)[-1]
            code = words[found.code] if found.code is not None and found.language == "shell" else \
                " ".join(words[found.skip + 1:]) if found.program == "eval" else ""
            if code and nesting < _MAX_NESTING:
                yield from _command_names(parse_shell(code, ctx.clock), ctx, nesting + 1)
        for scripts in command.subs:
            for script in scripts:
                yield from _command_names(script, ctx, nesting)


def command_names(text: str, ctx: Context) -> Iterator[str]:
    return _command_names(parse_shell(text, ctx.clock), ctx)


_MERGED = re.compile(UNEVALUATED + "([^" + UNEVALUATED + "]*+)" + UNEVALUATED)
_WORD = re.compile(r"[\w.+/-]++")
_MAX_MERGED = 64


@functools.lru_cache(maxsize=4096)
def _interprets(word: str) -> bool:
    return interpreter_language(word.rsplit("/", 1)[-1]) is not None


def _without_merged(text: str, bundled: dict[str, bool], ctx: Context, folder: str) -> tuple[list[str], bool]:
    """A recipe line with the texts left out that come from choices the reader did not read one by one:
    what a shell or an interpreter in the line gets when they are empty. And the same with one such text
    kept, for each that names a bundled file, which is then read as the script. Also whether there were
    more texts than are read."""
    spans = list(_MERGED.finditer(text))
    if not spans:
        return [], False

    def without(kept: int | None) -> str:
        out, at = [], 0
        for index, span in enumerate(spans):
            out += [text[at:span.start()], " " if index != kept else span[1]]
            at = span.end()
        return "".join(out + [text[at:]]).replace(UNEVALUATED, "")
    found = [without(None)]
    if not any(_interprets(word) for word in set(_WORD.findall(found[0]))):
        return [], False
    for index, span in enumerate(spans):
        for word in _WORD.findall(span[1])[:_MAX_MERGED]:
            if word not in bundled:
                bundled[word] = ctx.bundled(word, folder) is not None
        if any(bundled[word] for word in _WORD.findall(span[1])[:_MAX_MERGED]):
            if len(found) > _MAX_MERGED:
                return found, True
            found.append(without(index))
    return found, False


# $NAME, $1, $@, ${NAME}, ${NAME:-word} and the other forms that are empty when NAME is. Not ${NAME:?word}.
_SHELL_USE = re.compile(r"(?<![\\$])\$(?:([A-Za-z_]\w*+|[1-9@*])"
                        r"|\{([A-Za-z_]\w*+|[1-9@*])(?::?([-=+])([^{}]*+)|(?!:?\?)[#%/^,:@][^{}]*+)?\})")
_PLAIN_VALUE = r"=[^\s;&|'\"()`$<>\\]++"
# Plain assignments with a value, one after another, at the start of a line.
_SETS_FIRST = re.compile(r"(?:\s*+[A-Za-z_]\w*+" + _PLAIN_VALUE + r"[ \t]*+(?:;|&&|\n))*+")
_SET_NAME = re.compile(r"([A-Za-z_]\w*+)" + _PLAIN_VALUE)


def _without_unset(text: str, known: set[str]) -> str:
    """A recipe line as the shell runs it when the variables that nothing sets are not in the environment
    either: each expands to nothing, and ${NAME:-word} to the word. The line sets a variable when it starts
    with a plain assignment of a value to it. A line that names the variable again before the use may
    change it, with `unset` or in a way the reader does not follow, so it is then read as empty too."""
    first = _SETS_FIRST.match(text).end()
    sets = set(_SET_NAME.findall(text[:first]))
    named: dict[str, int] = {}  # Where the text first names a variable again, for the text of one pass.

    def unset(use: re.Match) -> str:
        name = use[1] or use[2]
        since = first if name in sets else 0 if name in known else None
        if since is not None:
            again = named.get(name)
            if again is None:  # Found once for each name: a slice of the text for each use is slow in a long one.
                found = re.compile(r"(?<![\w${])" + name + r"(?!\w)").search(text, since)
                again = named[name] = found.end() if found else len(text) + 1
            if again > use.start():
                return use[0]
        return use[4] if use[3] in ("-", "=") else ""
    for _ in range(_MAX_NESTING):  # ${A:-$B} is $B, which may be empty too.
        named.clear()
        text, before = _SHELL_USE.sub(unset, text), text
        if text == before:
            break
    return text


def analyse_lines(path: str, rows: list[tuple[int, str]], ctx: Context, folder: str, unevaluated: str,
                  unnamed: str, unsure: str, known: set[str]) -> FileResult:
    """Recipe lines of a Makefile, each with its line number. make gives each line to a shell of its own, so
    a `cd` and a shell variable end with the line. A file that one line writes decoded data to is still
    that file in a later line. A line may hold words marked UNEVALUATED: when one of them is the name of a
    command, what the line runs is not known, and the result is unread for the reason `unevaluated`. It is
    unread for the reason `unnamed` when a line pipes decoded data to a program that a variable names and
    nothing sets: the reader has put in every value the Makefile and the command give. When that program
    is given arguments that make a script unlikely, part of the file is not analysed, for the reason `unsure`.
    `known` holds the variables the shell has for certain. A line with another shell variable that nothing
    in it sets is also read with that variable empty."""
    flow, result = _Flow(path, "", ctx, folder), FileResult()
    line, read = 0, {""}
    bundled: dict[str, bool] = {}
    # One rule for many targets gives the same rows once for each target. For a text that comes more than
    # once, what depends on the text alone is worked out once: whether the name of a command is unevaluated,
    # and its readings, each as it stands and with the unset variables empty. `done` holds, for a reading of
    # such a text, what the flow held when it last read it and the hits it found. Between the lines of a
    # recipe the flow keeps only the files that decoded data was written to, which are added and never taken
    # away, and `unnamed` and `again`, which only rise. So a reading that comes again while those are the
    # same finds the same. Not while `maybe` holds a value: that is not followed here.
    repeated = {text for text, count in Counter(text for _, text in rows).items() if count > 1}
    names: dict[str, bool] = {}
    readings: dict[str, tuple[list[tuple[str, str]], bool]] = {}
    done: dict[str, tuple[tuple, list[tuple[int, str]]]] = {}
    try:
        for number, text in rows:
            again = text in repeated
            if UNEVALUATED in text and not result.unread:
                named = names.get(text) if again else None
                if named is None:
                    named = any(UNEVALUATED in name for name in command_names(text, ctx))
                    if again:
                        names[text] = named
                if named:
                    result.unread = unevaluated
            reading = readings.get(text) if again else None
            if reading is None:
                texts, over = [text], False
                if UNEVALUATED in text:
                    more, over = _without_merged(text, bundled, ctx, folder)
                    texts = [text.replace(UNEVALUATED, ""), *more]
                if "$" in text:
                    ctx.clock.left -= _UNSET_WORK * len(texts)
                reading = [(each, _without_unset(each, known) if "$" in each else each) for each in texts], over
                if again:
                    readings[text] = reading
            pairs, over = reading
            if over:  # What the interpreter runs is among texts that were not read.
                result.unread = result.unread or unevaluated
            if number != line:  # The readings of one line share much: each text is read once.
                line, read = number, {""}
            for index, pair in enumerate(pairs):
                for emptied, each in enumerate(pair):
                    if (index or emptied) and each.strip() in read:
                        continue
                    read.add(each.strip())
                    held = (len(flow.files), flow.unnamed, flow.again) if again and not flow.maybe else None
                    if held is not None and (last := done.get(each)) is not None and last[0] == held:
                        flow.hits = (flow.hits + last[1])[:_MAX_LINE_HITS]
                        continue
                    found = len(flow.hits)
                    ctx.clock.left -= _LINE_WORK
                    flow.text, flow.cwd, flow.where, flow.left = each, folder, ".", []
                    flow.kept_cwd, flow.kept_where = folder, "."
                    flow.trusted = set(_SET_NAME.findall(each[:_SETS_FIRST.match(each).end()]))
                    flow.vars.clear()
                    flow.values.clear()
                    flow.exported.clear()
                    flow.functions.clear()
                    for kept in (flow.kept_values, flow.kept_maybe, flow.kept_exported, flow.kept_vars,
                                 flow.kept_functions):
                        kept.clear()
                    flow.moves.clear()
                    flow.moved[0] = False
                    flow.log.clear()
                    flow.bodies.clear()
                    flow.inputs.clear()
                    flow.held.clear()
                    flow.script(parse_shell(each, ctx.clock, bool(flow.files)))
                    if held is not None and len(flow.hits) < _MAX_LINE_HITS:  # At the most, one may be missing.
                        done[each] = held, flow.hits[found:]
            result.hits += [(number, kind) for _, kind in flow.hits]
            flow.hits.clear()
    except WorkLimit as limit:  # What was found before the limit still counts.
        result.hits += [(number, kind) for _, kind in flow.hits]
        result.deps = flow.deps
        limit.found = result
        raise
    result.deps = flow.deps
    result.unread = result.unread or (unnamed if flow.unnamed == 2 else "")
    result.partial = [unsure] if flow.unnamed == 1 else []
    return result


def analyse_package(path: str, text: str, script: str | None, ctx: Context) -> FileResult:
    """The package.json scripts an install or `run` command starts."""
    try:
        package = json.loads(text)
    except (ValueError, RecursionError):
        return FileResult(unread="package.json does not parse")
    scripts = package.get("scripts") if isinstance(package, dict) else None
    result = FileResult()
    if not isinstance(scripts, dict):
        return result
    names = (f"pre{script}", script, f"post{script}") if script else _LIFECYCLE
    for name in names:
        command = scripts.get(name)
        if isinstance(command, str):
            found = analyse_shell(path, command, ctx)
            line = text.count("\n", 0, max(text.find(json.dumps(name)), 0)) + 1
            result.hits += [(line, kind) for _, kind in found.hits]
            result.deps += found.deps
            result.unread = result.unread or found.unread
            result.partial += [reason for reason in found.partial if reason not in result.partial]
    return result


# PowerShell, Perl and Ruby get a statement-level check: a decoder (or a variable that holds its result) and an
# execution call in the same statement.
_OTHER = {
    "powershell": (("frombase64string", "decompress", "gzipstream", "deflatestream"),
                   {"iex", "invoke-expression", "invoke-command", "icm", "start-process", "create", "invoke",
                    "-encodedcommand", "-enc"}),
    "perl": (("decode_base64", "decode_base32", "uncompress", "inflate", "gunzip", "unpack"),
             {"eval", "system", "exec", "qx", "do"}),
    "ruby": (("decode64", "inflate", "unpack", "unpack1", "gunzip"),
             {"eval", "instance_eval", "class_eval", "module_eval", "system", "exec", "spawn", "popen", "load"}),
}
_OTHER_TOKEN = re.compile(
    r"(?P<comment>(?<![$\w])#[^\n]*+)|(?P<string>\"(?:[^\"\\`\n]++|[\\`][^\n]?)*+\"?|'[^'\n]*+'?)"
    r"|(?P<word>[$@%]?[\w-]++)|(?P<end>[;\n])|(?P<other>\s++|.)", re.S)


def analyse_other(language: str, text: str, ctx: Context) -> FileResult:
    decoders, sinks = _OTHER[language]
    result = FileResult()
    tainted: set[str] = set()
    words: list[str] = []
    line, start, count = 1, 1, 0
    for token in _OTHER_TOKEN.finditer(text + "\n"):
        kind = token.lastgroup
        count += 1
        if not count & 4095:
            ctx.clock.check()
        if kind == "word":
            words.append(token[0].lower())
        elif kind == "other":
            if token[0] in "={":
                words.append(token[0])
        elif kind == "end":
            if words:
                opaque = any(word in tainted or any(name in word for name in decoders) for word in words)
                runs = any(word in sinks and not (word in ("eval", "do") and words[i + 1:i + 2] == ["{"])
                           for i, word in enumerate(words))
                names = [word for word in words[:3] if word not in ("my", "our", "local", "=", "{")]
                encoded = language == "powershell" and not {"powershell", "pwsh"}.isdisjoint(words) \
                    and not {"-encodedcommand", "-enc", "-ec", "-e"}.isdisjoint(words)
                if (opaque and runs) or encoded:
                    if len(result.hits) < 4:
                        result.hits.append((start, "decode_exec"))
                elif names and "=" in words[:4] and words.index("=") <= 2:
                    (tainted.add if opaque else tainted.discard)(names[0])
                words = []
            if token[0] == "\n":
                line += 1
            start = line
    return result
