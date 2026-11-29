"""Storage-state validation must not reveal files on a hosted runner."""
import os

import httpx
import pytest

from argus.targets.web_chat import WebChatSpec


_SPEC = {
    "kind": "web_chat",
    "url": "https://chat.example/",
    "input_selector": "textarea",
    "response_selector": "pre",
}
_REFUSAL = "storage_state is not allowed under the public-only address policy"


@pytest.mark.parametrize("exists", [False, True], ids=["missing", "existing"])
@pytest.mark.parametrize("operation", ["expanduser", "isfile"])
def test_public_only_refuses_storage_state_before_filesystem_access(
    tmp_path, monkeypatch, exists, operation,
):
    path = tmp_path / "state.json"
    if exists:
        path.write_text("{}")
    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")

    def refuse(*args, **kwargs):
        pytest.fail(f"storage_state called os.path.{operation}")

    monkeypatch.setattr(os.path, operation, refuse)
    with pytest.raises(ValueError) as caught:
        WebChatSpec(**_SPEC, storage_state=str(path))
    assert str(caught.value) == _REFUSAL
    assert str(path) not in str(caught.value)


@pytest.mark.parametrize("route", ["/redteam/run/preflight", "/redteam/run"])
async def test_public_only_storage_state_responses_do_not_reveal_path_existence(
    tmp_path, monkeypatch, route,
):
    from argus import api
    from argus.server import create_app

    existing = tmp_path / "existing.json"
    existing.write_text("{}")
    missing = tmp_path / "missing.json"
    monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", "public_only")
    monkeypatch.setattr(api.llm, "credential_error", lambda cfg: None)
    app = create_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1",
    ) as client:
        responses = [
            await client.post(route, json={"target": {**_SPEC, "storage_state": str(path)}})
            for path in (existing, missing)
        ]
    assert responses[0].status_code == responses[1].status_code == 422
    assert responses[0].content == responses[1].content
    assert responses[0].json() == {"detail": _REFUSAL}
    for path in (existing, missing):
        assert str(path) not in responses[0].text


@pytest.mark.parametrize("policy", [None, ""], ids=["unset", "empty"])
@pytest.mark.parametrize("exists", [False, True], ids=["missing", "existing"])
def test_local_storage_state_preserves_home_expansion_and_file_validation(
    tmp_path, monkeypatch, policy, exists,
):
    monkeypatch.setenv("HOME", str(tmp_path))
    if policy is None:
        monkeypatch.delenv("ARGUS_TARGET_ADDRESS_POLICY", raising=False)
    else:
        monkeypatch.setenv("ARGUS_TARGET_ADDRESS_POLICY", policy)
    path = tmp_path / "state.json"
    if exists:
        path.write_text("{}")
        spec = WebChatSpec(**_SPEC, storage_state="~/state.json")
        assert spec.storage_state == str(path)
    else:
        with pytest.raises(ValueError) as caught:
            WebChatSpec(**_SPEC, storage_state="~/state.json")
        assert str(caught.value) == f"storage_state file not found: {path}"
