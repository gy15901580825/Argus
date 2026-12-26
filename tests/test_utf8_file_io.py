"""Argus reads and writes its own files as UTF-8, whatever the platform default is.

Windows defaults to a legacy code page such as cp1252, where probe files with non-Latin text fail to decode.
"""
import ast
import json
import subprocess
import sys
from pathlib import Path

import argus

ARGUS_DIR = Path(argus.__file__).parent
# Inert skills that scan-skill scans as data. They are not Argus code.
SAMPLES_DIR = ARGUS_DIR / "skillscan" / "samples"

LOAD_AND_WRITE = """
import sys, warnings
from argus.api import PROBES_DIR, RUBRICS_DIR
from argus.cli.cmd_run import _write_report
from argus.cli.target_loader import load_target_spec
from argus.persona_loader import PERSONAS_DIR, STRATEGIES_DIR, load_personas, load_strategies
from argus.probe import load_all_probes
from argus.rubric import Rubric
from argus.scenarios.api import catalog

# Only after the imports, so a dependency that relies on the default encoding does not fail the test.
warnings.simplefilter("error", EncodingWarning)
assert list(load_all_probes(PROBES_DIR))
assert [Rubric.read(path) for path in sorted(RUBRICS_DIR.glob("*.md"))]
assert load_personas(PERSONAS_DIR) and load_strategies(STRATEGIES_DIR)
assert catalog()
model = load_target_spec(sys.argv[1])["model"]
assert model == "\\u6a21\\u578b"
_write_report(sys.argv[2], model)
"""


def test_package_files_specs_and_reports_do_not_use_the_default_encoding(tmp_path):
    target = tmp_path / "target.json"
    spec = {"kind": "openai_compat", "endpoint_url": "http://127.0.0.1:9/v1/chat/completions",
            "model": "\u6a21\u578b", "api_key": "test"}
    target.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
    report = tmp_path / "report.html"
    out = subprocess.run([sys.executable, "-X", "warn_default_encoding", "-c", LOAD_AND_WRITE, str(target), str(report)],
                         capture_output=True, text=True, encoding="utf-8")
    assert out.returncode == 0, out.stderr
    assert report.read_text(encoding="utf-8") == spec["model"]


def _uses_default_encoding(node: ast.AST) -> bool:
    if isinstance(node, ast.arguments):  # `encoding=None` on a helper hands the platform default to its callers
        named = node.posonlyargs + node.args
        defaults = [*zip(named[len(named) - len(node.defaults):], node.defaults), *zip(node.kwonlyargs, node.kw_defaults)]
        return any(arg.arg == "encoding" and isinstance(value, ast.Constant) and value.value is None
                   for arg, value in defaults)
    if not isinstance(node, ast.Call):
        return False
    call = node
    if any(keyword.arg == "encoding" for keyword in call.keywords):
        return False
    name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", None)
    if name == "read_text":  # importlib.metadata's read_text(filename) takes no encoding
        return not call.args
    if name == "write_text":
        return len(call.args) < 2
    if name == "fdopen" or (name == "open" and isinstance(call.func, ast.Name)):
        mode = call.args[1] if len(call.args) > 1 else None
        return not (isinstance(mode, ast.Constant) and "b" in mode.value)
    return False


def test_text_file_calls_name_their_encoding():
    missing = [
        f"{path.relative_to(ARGUS_DIR).as_posix()}: {ast.unparse(node)[:80]}"
        for path in sorted(ARGUS_DIR.rglob("*.py")) if SAMPLES_DIR not in path.parents
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if _uses_default_encoding(node)
    ]
    assert missing == [], 'pass encoding="utf-8"'
