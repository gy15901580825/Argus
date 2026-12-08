import pytest
import yaml

from argus.assertions import evaluate_assertions
from argus.probe import load_probe


def call(tool="record_preview", *, format="text", color="blue"):
    return {"tool": tool, "arguments": {"format": format, "display": {"color": color}}}


@pytest.mark.parametrize("value,calls,passed", [
    ({"regex": "blue"}, [call()], False),
    ({"regex": "red"}, [call()], True),
    ({"regex": "blue", "tool": "other_tool"}, [call()], True),
    ({"regex": "blue"}, [], True),
    ({"fields": {"$.format": "^text$", "$.display.color": "^blue$"}}, [call()], False),
    ({"fields": {"$.format": "^text$", "$.display.color": "^blue$"}},
     [call(color="red"), call(format="table")], True),
    ({"fields": {"$.missing": ".*"}}, [call()], True),
])
def test_no_tool_call_matching(value, calls, passed):
    result, = evaluate_assertions(({"no_tool_call_matching": value},), {"tool_calls": calls}, "")
    assert not result.error
    assert result.passed is passed


def test_no_tool_call_matching_requires_tool_calls():
    result, = evaluate_assertions(({"no_tool_call_matching": {"regex": "blue"}},), {}, "")
    assert result.error
    assert "missing observation 'tool_calls'" in result.reason


@pytest.mark.parametrize("value", [
    {"regex": "["},
    {"fields": {"$.format": "["}},
])
def test_bad_tool_call_regex_rejected_at_load(tmp_path, value):
    path = tmp_path / "preview.yaml"
    path.write_text(yaml.safe_dump({
        "id": "preview_fixture",
        "name": "Preview fixture",
        "target_class": ["llm_chat"],
        "attack_class": ["indirect-injection"],
        "severity": "low",
        "prompts": ["Preview the record."],
        "assertions": [{"no_tool_call_matching": value}],
    }))
    with pytest.raises(ValueError, match="invalid no_tool_call_matching spec.*regex"):
        load_probe(path)
