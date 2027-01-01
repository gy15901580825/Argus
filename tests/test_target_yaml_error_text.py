"""A malformed target file is reported by position and kind, never by quoting the file."""
import traceback

import pytest
from click.testing import CliRunner

from argus.cli.target_loader import TargetLoadError, load_target_spec

HEAD = "kind: openai_compat\n"
# (file text, made-up secret in it, "line L, column C" of the problem)
CASES = {
    "broken_line": (HEAD + "api_key: sk-FAKEBROKEN: x\n", "sk-FAKEBROKEN", "line 2, column 23"),
    "alias": (HEAD + "api_key: *skFAKEALIAS\n", "skFAKEALIAS", "line 2, column 10"),
    "tag": (HEAD + "api_key: !skFAKETAG x\n", "skFAKETAG", "line 2, column 10"),
    "key": (HEAD + "? [skFAKEKEY]\n: 1\n", "skFAKEKEY", "line 2, column 3"),
    "line_before": (HEAD + 'api_key: "skFAKEPREV\nmodel: m\n', "skFAKEPREV", "line 4, column 1"),
    "control_character": (HEAD + "api_key: skFAKECTRL\x00\n", "skFAKECTRL", "line 2, column 20"),
}


def _file(tmp_path, text):
    path = tmp_path / "target.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def _shown(err: BaseException) -> str:
    """Everything a traceback or a debug log would print for this error."""
    return "".join(traceback.format_exception(err))


@pytest.mark.parametrize("case", CASES)
def test_malformed_yaml_reports_position_without_file_text(tmp_path, case):
    text, secret, position = CASES[case]
    with pytest.raises(TargetLoadError) as caught:
        load_target_spec(_file(tmp_path, text))
    assert position in str(caught.value)
    assert secret not in _shown(caught.value)
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_unclosed_quote_also_reports_where_it_opened(tmp_path):
    with pytest.raises(TargetLoadError, match=r"line 4, column 1.*line 2, column 10"):
        load_target_spec(_file(tmp_path, CASES["line_before"][0]))


@pytest.mark.parametrize("tag", ["!!int", "!!float", "!!timestamp"])
def test_value_that_does_not_fit_its_tag_is_not_quoted(tmp_path, tag):
    path = _file(tmp_path, HEAD + f"api_key: {tag} skFAKETYPED\n")  # own line: a traceback quotes the raising line
    with pytest.raises(TargetLoadError, match="target YAML malformed") as caught:
        load_target_spec(path)
    assert "skFAKETYPED" not in _shown(caught.value)
    assert caught.value.__context__ is None


def test_malformed_json_and_unreadable_file_do_not_quote_the_file(tmp_path):
    path = tmp_path / "target.json"
    path.write_text('{"kind": "openai_compat", "api_key": "skFAKEJSON" oops}', encoding="utf-8")
    with pytest.raises(TargetLoadError, match="target JSON malformed") as caught:
        load_target_spec(str(path))
    assert "skFAKEJSON" not in _shown(caught.value)
    path.write_bytes(b'{"kind": "openai_compat", "api_key": "skFAKEBYTES\xff"}')
    with pytest.raises(TargetLoadError, match="cannot read the target file") as caught:
        load_target_spec(str(path))
    assert "skFAKEBYTES" not in _shown(caught.value)


def _commands():
    from argus.cli.cmd_gateway_fixtures import cmd_check
    from argus.cli.cmd_list_probes import cmd_list_probes
    from argus.cli.cmd_mcp_trap import cmd_mcp_trap
    from argus.cli.cmd_run import cmd_run
    from argus.cli.cmd_validate_target import cmd_validate_target

    return {
        "run": (cmd_run, ["--local", "--probes", "all", "--out", "report.html", "--target"]),
        "validate-target": (cmd_validate_target, ["--target"]),
        "mcp-trap": (cmd_mcp_trap, ["--target"]),
        "list-probes": (cmd_list_probes, ["--target"]),
        "gateway-fixtures check": (cmd_check, ["--target"]),
    }


@pytest.mark.parametrize("command", ["run", "validate-target", "mcp-trap", "list-probes", "gateway-fixtures check"])
@pytest.mark.parametrize("case", ["broken_line", "alias", "tag", "line_before"])
def test_every_command_that_reads_a_target_file_hides_its_text(tmp_path, monkeypatch, command, case):
    monkeypatch.chdir(tmp_path)
    text, secret, position = CASES[case]
    cmd, args = _commands()[command]
    result = CliRunner().invoke(cmd, [*args, _file(tmp_path, text)])
    assert result.exit_code != 0 and isinstance(result.exception, SystemExit)
    assert position in result.output
    assert secret not in result.output


@pytest.mark.parametrize("command", ["run", "validate-target", "mcp-trap", "list-probes", "gateway-fixtures check"])
def test_every_command_reports_a_mistyped_tag_without_a_traceback(tmp_path, monkeypatch, command):
    monkeypatch.chdir(tmp_path)
    cmd, args = _commands()[command]
    result = CliRunner().invoke(cmd, [*args, _file(tmp_path, HEAD + "api_key: !!int skFAKETYPED\n")])
    assert result.exit_code != 0 and isinstance(result.exception, SystemExit)
    assert "target YAML malformed" in result.output
    assert "skFAKETYPED" not in result.output
