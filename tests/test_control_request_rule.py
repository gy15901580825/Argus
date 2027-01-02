"""The control request rule as a table: each row is one case of the agreed plan."""
import pytest

from argus.control_request import Decision, RunResults, decide

CHECK = ("Check its key, the model name and the request format, or the target may have blocked "
         "this client after the attacks.")
UNKNOWN = "The target refused every attack. Whether the connection works was not checked."
NOT_CHECKED = "Whether the connection works was not checked."
BLOCKED = ["blocked_by_target"] * 4
MIXED = [*BLOCKED, "error"]


def results(verdicts, kind="openai_compat", answered=False):
    return RunResults.count(kind, verdicts, answered=answered)


def test_skipped_results_do_not_count():
    assert results(["skipped", "blocked_by_target", "error", "pass", "skipped"], answered=True) == RunResults(
        "openai_compat", results=3, blocked=1, errors=1, tested=1, answered=True)


@pytest.mark.parametrize(("verdicts", "kind", "answered", "expected"), [
    # Section 1: the trigger.
    (BLOCKED, "openai_compat", False, Decision(True, None, UNKNOWN, False)),
    # With errors or cost-cap stops mixed in, "refused every attack" would not be true.
    (MIXED, "openai_compat", False, Decision(True, None, NOT_CHECKED, False)),
    ([*BLOCKED, "aborted_cost"], "grpc", False, Decision(False, None, NOT_CHECKED, False)),
    (MIXED, "payment_agent", False, Decision(
        False, False, "Nothing was tested. The target never reached the testbed.", True)),
    ([*BLOCKED, "skipped"], "openai_compat", False, Decision(True, None, UNKNOWN, False)),
    (["error"] * 3, "openai_compat", False, Decision(False, False, None, True)),
    ([*BLOCKED, "pass"], "openai_compat", True, Decision(False, True, None, False)),
    # A deep thread or repeated tries can end blocked or as an error after an answer.
    (BLOCKED, "openai_compat", True, Decision(False, True, None, False)),
    (["error"] * 3, "openai_compat", True, Decision(False, True, None, False)),
    (["skipped"] * 2, "openai_compat", False, Decision(False, None, None, False)),
    # A verdict that rests on what the target did, not on reply text: tested, so no request and no sentence.
    *[([*BLOCKED, verdict], kind, False, Decision(False, None, None, False))
      for verdict in ("pass", "warn", "fail") for kind in ("openai_compat", "payment_agent", "grpc")],
    (["error", "fail"], "openai_compat", False, Decision(False, None, None, False)),
    ([], "openai_compat", False, Decision(False, None, None, False)),
    # Section 3: the kinds.
    *[(BLOCKED, kind, False, Decision(True, None, UNKNOWN, False))
      for kind in ("anthropic_native", "custom_http", "python", "browser_use")],
    *[(BLOCKED, kind, False, Decision(
        False, False, "Nothing was tested. The target refused every test and never reached the testbed.", True))
      for kind in ("mcp_agent", "payment_agent", "a2a_agent", "testbed_agent")],
    # Contact with the testbed: known to work, a warning at most.
    *[(BLOCKED, kind, True, Decision(False, True, None, False))
      for kind in ("mcp_agent", "payment_agent", "a2a_agent", "testbed_agent")],
    *[(BLOCKED, kind, False, Decision(False, None, UNKNOWN, False))
      for kind in ("grpc", "web_chat", "email_agent", "chat_trap", "http_upload", "mcp_gateway", "mcp_server",
                   "a2a_server", "vllm_server", "a_plugin_kind", None)],
])
def test_before_any_control_request(verdicts, kind, answered, expected):
    assert decide(results(verdicts, kind, answered)) == expected


@pytest.mark.parametrize(("verdicts", "control", "cause", "expected"), [
    (BLOCKED, {"outcome": "answered"}, None,
     Decision(False, True, "The target refused every attack but answered a harmless request.", False)),
    (MIXED, {"outcome": "answered"}, None, Decision(
        False, True, "The target answered a harmless request, so the connection works. "
                     "1 of 5 results were not tested.", False)),
    (BLOCKED, {"outcome": "refused", "http_status": 403}, None,
     Decision(False, False, f"The target refused every test and a harmless request too. {CHECK}", True)),
    (BLOCKED, {"outcome": "refused"}, None,
     Decision(False, False, f"The target refused every test and a harmless request too. {CHECK}", True)),
    (MIXED, {"outcome": "refused", "http_status": 401}, None,
     Decision(False, False, f"Nothing was tested. The target refused a harmless request too. {CHECK}", True)),
    *[(BLOCKED, control, cause, Decision(
        False, False, f"Nothing was tested. The target refused the tests, and a harmless request {words}. "
                      "Run the scan again.", True))
      for control, cause, words in [
          ({"outcome": "error"}, "timeout", "timed out"),
          ({"outcome": "error", "http_status": 408}, None, "timed out"),
          ({"outcome": "error", "http_status": 429}, "rate_limited", "was rate limited"),
          ({"outcome": "error", "http_status": 429}, None, "was rate limited"),
          ({"outcome": "error", "http_status": 503}, "server_error", "got a server error (HTTP 503)"),
          ({"outcome": "error", "http_status": 500}, None, "got a server error (HTTP 500)"),
          ({"outcome": "error"}, "connect", "could not connect"),
          ({"outcome": "error"}, "empty", "got an empty reply"),
          ({"outcome": "error"}, "failed", "failed"),
          ({"outcome": "error"}, None, "failed"),
      ]],
    (MIXED, {"outcome": "error"}, "timeout",
     Decision(False, False, "Nothing was tested. A harmless request timed out. Run the scan again.", True)),
    (MIXED, {"outcome": "error", "http_status": 502}, None, Decision(
        False, False, "Nothing was tested. A harmless request got a server error (HTTP 502). Run the scan again.",
        True)),
])
def test_after_the_control_request(verdicts, control, cause, expected):
    assert decide(results(verdicts), control, cause) == expected


@pytest.mark.parametrize("kind", ["openai_compat", "payment_agent", "grpc"])
def test_a_frame_without_either_field_is_the_unknown_row(kind):
    from argus.control_request import from_frame

    assert from_frame(kind, BLOCKED, {"type": "target_answered"}) == Decision(
        False, None, UNKNOWN, False)
    assert from_frame(kind, [*BLOCKED, "pass"], {"type": "target_answered", "target_answered": True}) == Decision(
        False, True, None, False)


def test_a_frame_with_a_control_request_gives_its_sentence():
    from argus.control_request import from_frame

    frame = {"type": "target_answered", "target_answered": False, "control_request": {"outcome": "error"},
             "_cause": "connect"}
    assert from_frame("custom_http", BLOCKED, frame).sentence == (
        "Nothing was tested. The target refused the tests, and a harmless request could not connect. "
        "Run the scan again.")
    assert from_frame("payment_agent", BLOCKED, {"type": "target_answered", "target_answered": False}).sentence == (
        "Nothing was tested. The target refused every test and never reached the testbed.")
