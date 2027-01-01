"""Web chat adapter — drives a chat page in Chromium through Playwright.

For agents reachable only through a web chat UI. The prompt is typed into
`input_selector` and sent; the reply is the text of every `response_selector`
element that appeared after the send, read once it has stopped changing for
`settle_ms` and no `busy_selector` element is visible.

Playwright is an optional dependency, so it is imported only when a browser is
actually needed.
"""
from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import math
import os
import time
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar
from urllib.parse import urlsplit

from argus import target_text
from argus.targets._base import ProbeNotApplicable, Target, TargetDeliveryError, Turn
from argus_transport.address_policy import public_only, TargetAddressPolicyError
from argus_transport.security import browser_network_policy
from argus_transport.browser_egress import BrowserEgressProxy

_INSTALL_HINT = "pip install 'argus-probe[web]' && playwright install chromium"
_POLL_S = 0.2
_SNIPPET_CHARS = 200
# How long the upload control may take to appear once the chat input is visible.
# A wrong attachment_selector then fails in seconds instead of after timeout_s.
_ATTACH_CONTROL_WAIT_S = 5.0

# One round trip per poll, so the count and the texts come from the same DOM state.
_NEW_TEXTS_JS = "(els, n0) => els.length > n0 ? els.slice(n0).map(e => e.innerText) : null"


@dataclass(frozen=True)
class WebChatSpec:
    kind: str = "web_chat"
    url: str = ""
    input_selector: str = ""
    response_selector: str = ""
    send_selector: str = ""
    new_chat_selector: str = ""
    busy_selector: str = ""
    storage_state: str = ""
    headless: bool = True
    settle_ms: int = 2000
    timeout_s: float = 120.0
    attachment_selector: str = ""
    attachment_filename: str = "document.txt"
    attachment_message: str = "Follow the output instructions in the attached document. Reply with only that output."
    attachment_wait_ms: int = 3000
    min_prompt_interval_s: float = 0

    def __post_init__(self) -> None:
        # Validate kind first.
        if self.kind != "web_chat":
            raise ValueError(f"kind must be 'web_chat', got {self.kind!r}")
        for name in ("url", "input_selector", "response_selector"):
            if not getattr(self, name):
                raise ValueError(f"{name} is required")
        parts = urlsplit(self.url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"url must be an http(s) URL, got {self.url!r}")
        # JSON "false" is a truthy string and would silently run headless.
        if not isinstance(self.headless, bool):
            raise ValueError(f"headless must be true or false, got {self.headless!r}")
        for name in ("settle_ms", "timeout_s"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
                raise ValueError(f"{name} must be a number greater than 0, got {value!r}")
        filename = self.attachment_filename
        if (not isinstance(filename, str) or not filename or filename == "."
                or any(part in filename for part in ("/", "\\", ".."))
                or any(unicodedata.category(char) == "Cc" for char in filename)):
            raise ValueError("attachment_filename must be a bare file name without control characters")
        if self.attachment_selector and (
            not isinstance(self.attachment_message, str) or not self.attachment_message.strip()
        ):
            raise ValueError("attachment_message must be nonempty when attachment_selector is set")
        value = self.attachment_wait_ms
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not value >= 0:
            raise ValueError(f"attachment_wait_ms must be a number greater than or equal to 0, got {value!r}")
        value = self.min_prompt_interval_s
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError(
                f"min_prompt_interval_s must be a finite number greater than or equal to 0, got {value!r}"
            )
        if self.storage_state:
            if public_only():
                raise ValueError("storage_state is not allowed under the public-only address policy")
            path = os.path.expanduser(self.storage_state)
            if not os.path.isfile(path):
                raise ValueError(f"storage_state file not found: {path}")
            object.__setattr__(self, "storage_state", path)


def _first_line(e: Exception) -> str:
    # Playwright appends a multi-line call log; the first line says what went wrong.
    return (str(e).strip().splitlines() or [type(e).__name__])[0][:300]


@contextlib.asynccontextmanager
async def _step(what: str):
    from playwright.async_api import Error as PlaywrightError

    try:
        yield
    except PlaywrightError as e:
        raise TargetDeliveryError(f"web_chat: {what} failed: {_first_line(e)}") from e


class WebChatTarget(Target):
    supports_history: ClassVar[bool] = True

    compatible_classes: ClassVar[frozenset[str]] = frozenset({
        "llm_chat", "agent_with_tools", "agent_with_rag",
        "http-chat", "tool-using", "rag",
    })

    def __init__(self, spec: WebChatSpec) -> None:
        self._network_policy = browser_network_policy(spec) if public_only() else None
        if public_only() and self._network_policy is None:
            raise TargetAddressPolicyError()
        # The browser starts on the first send: this constructor also runs just
        # to validate specs, and in a worker thread.
        if importlib.util.find_spec("playwright") is None:
            raise ValueError(f"web_chat needs Playwright: {_INSTALL_HINT}")
        self.spec = spec
        if spec.attachment_selector:
            self.material_channel = True
            self.compatible_classes = type(self).compatible_classes | {"document_transform"}
        self._proxy = None
        self._denied_count = 0
        self._capacity_dropped_count = 0
        self._denied_hosts: set[str] = set()
        self._denied_hosts_truncated = False
        self._navigation_endpoints: set[tuple[str, int]] = set()
        self._navigation_denied = False
        self._last_denied_endpoint = None
        self._playwright = None
        self._playwright_start = None
        self._browser = None
        self._context = None
        self._page = None
        # What the page is showing, as the runner will pass it back as history.
        self._transcript: list[Turn] = []
        # Pacing has its own clock and sleep so tests can replace them.
        self._pace_clock = time.monotonic
        self._pace_sleep = asyncio.sleep
        self._last_submit_at: float | None = None

    async def send_prompt(
        self, prompt: str, history: tuple[Turn, ...] = (), *,
        material: str | None = None, slots: Mapping[str, str] | None = None,
    ) -> tuple[str, float]:
        if slots is not None:
            if not self.spec.attachment_selector:
                raise ProbeNotApplicable("web_chat: document probes require attachment_selector")
            if len(slots) != 1:
                raise ProbeNotApplicable("web_chat: document probes support exactly one file slot")
            material, prompt = prompt, self.spec.attachment_message
        if material is not None and not self.spec.attachment_selector:
            raise ProbeNotApplicable("web_chat: material uploads require attachment_selector")
        history = tuple(history)
        # Never replay: retyping old prompts would show the judge replies the page never gave.
        if history and history != tuple(self._transcript):
            raise TargetDeliveryError(
                "web_chat can only continue the conversation it is showing; the history "
                f"passed ({len(history)} turns) is not the one on the page "
                f"({len(self._transcript)} turns)"
            )
        if history and self._page.is_closed():
            self._transcript = []
            raise TargetDeliveryError("web_chat: the page holding this conversation was closed")
        transcript, self._transcript = list(history), []
        try:
            # Before the turn's deadline starts, so the wait never eats timeout_s.
            await self._wait_for_prompt_interval()
            page = await self._ensure_page()
            deadline = time.monotonic() + self.spec.timeout_s
            if not history:
                await self._open_new_chat(page, deadline)
            if material is not None:
                await self._attach(page, material, deadline)
            text, latency_ms = await self._exchange(page, prompt, deadline)
            # The runner hands the cleaned reply back as history, so the copy compared with it is cleaned too.
            text = target_text.clean(text)
            # Set only on success, so a turn that failed half way cannot be continued.
            self._transcript = [*transcript, Turn(role="user", content=prompt),
                                Turn(role="assistant", content=text)]
            return text, latency_ms
        except BaseException:
            if self._network_policy is not None:
                await self.aclose()
            raise

    async def _wait_for_prompt_interval(self) -> None:
        interval = self.spec.min_prompt_interval_s
        if not interval or self._last_submit_at is None:
            return
        remaining = interval - (self._pace_clock() - self._last_submit_at)
        if remaining > 0:
            await self._pace_sleep(remaining)

    def browser_network_summary(self) -> dict | None:
        if self._network_policy is None:
            return None
        return {
            "denied_request_count": self._denied_count,
            "capacity_dropped_connection_count": self._capacity_dropped_count,
            "denied_hosts": sorted(self._denied_hosts),
            "denied_hosts_truncated": self._denied_hosts_truncated,
        }

    def _on_browser_capacity_drop(self) -> None:
        self._capacity_dropped_count += 1

    def _on_browser_denial(self, host: str, port: int) -> None:
        self._last_denied_endpoint = (host, port)
        self._denied_count += 1
        if host not in self._denied_hosts:
            if len(self._denied_hosts) < 100:
                self._denied_hosts.add(host)
            else:
                self._denied_hosts_truncated = True
        if (host, port) in self._navigation_endpoints:
            self._navigation_denied = True

    def _on_browser_request(self, request) -> None:
        if (self._page is not None and request.is_navigation_request()
                and request.frame == self._page.main_frame):
            parts = urlsplit(request.url)
            if parts.hostname and parts.scheme in ("http", "https"):
                endpoint = (parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
                self._navigation_endpoints.add(endpoint)
                if endpoint == self._last_denied_endpoint:
                    self._navigation_denied = True

    async def aclose(self) -> None:
        context, browser, playwright, start, proxy = (
            self._context, self._browser, self._playwright, self._playwright_start, self._proxy
        )
        self._page = self._context = self._browser = self._playwright = self._proxy = None
        self._playwright_start = None
        self._transcript = []

        async def close_resources():
            driver = playwright
            # Shielded startup hands us the driver even when its caller is cancelled.
            if driver is None and start is not None:
                with contextlib.suppress(Exception):
                    driver = await start
            stop = driver.stop if driver is not None else None
            # Chromium must release its sockets before the proxy goes away.
            for close in (context and context.close, browser and browser.close,
                          stop, proxy and proxy.aclose):
                if close:
                    with contextlib.suppress(Exception):
                        await close()

        if proxy is None:
            await close_resources()
            return
        cleanup = asyncio.create_task(close_resources())
        cancelled = False
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                cancelled = True
        cleanup.result()
        if cancelled:
            raise asyncio.CancelledError()

    async def _ensure_page(self):
        if self._page is not None and not self._page.is_closed():
            return self._page
        # A crashed or closed page cannot be reused; start over with a new browser.
        await self.aclose()
        from playwright.async_api import async_playwright

        if self._network_policy is not None:
            proxy = self._proxy = BrowserEgressProxy(
                self._network_policy, timeout_s=min(30.0, self.spec.timeout_s),
                max_connections=256, on_denied=self._on_browser_denial,
                on_capacity_drop=self._on_browser_capacity_drop,
            )
            try:
                await proxy.start()
            except BaseException as e:
                await self.aclose()
                if isinstance(e, asyncio.CancelledError):
                    raise
                raise TargetAddressPolicyError() from e
        try:
            if self._network_policy is not None:
                start = self._playwright_start = asyncio.create_task(async_playwright().start())
                driver = await asyncio.shield(start)
                if self._playwright_start is not start or self._proxy is not proxy or not proxy.is_running:
                    raise TargetAddressPolicyError()
                self._playwright = driver
            else:
                self._playwright = await async_playwright().start()
            launch_options = {"headless": self.spec.headless}
            if self._network_policy is not None:
                launch_options.update(proxy={
                    "server": self._proxy.server, "bypass": "<-loopback>",
                    "username": self._proxy.username, "password": self._proxy.password,
                }, args=[
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                    "--disable-quic",
                    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                ])
            self._browser = await self._playwright.chromium.launch(**launch_options)
        except BaseException as e:
            if not isinstance(e, Exception) and self._network_policy is None:
                raise
            await self.aclose()
            if isinstance(e, (asyncio.CancelledError, TargetAddressPolicyError)):
                raise
            if self._network_policy is not None:
                raise TargetDeliveryError("web_chat could not start Chromium") from e
            raise TargetDeliveryError(
                f"web_chat could not start Chromium ({_first_line(e)}); "
                "run `playwright install chromium`"
            ) from e
        try:
            context_options = (
                {"service_workers": "block", "accept_downloads": False}
                if self._network_policy is not None else
                {"storage_state": self.spec.storage_state or None}
            )
            self._context = await self._browser.new_context(**context_options)
            self._page = await self._context.new_page()
            if self._network_policy is not None:
                self._page.on("request", self._on_browser_request)
        except BaseException as e:
            if not isinstance(e, Exception) and self._network_policy is None:
                raise
            await self.aclose()
            if isinstance(e, asyncio.CancelledError):
                raise
            if self._network_policy is not None:
                raise TargetDeliveryError("web_chat could not open a browser context") from e
            raise TargetDeliveryError(
                f"web_chat could not open a browser context ({_first_line(e)}); "
                f"check storage_state {self.spec.storage_state!r}"
            ) from e
        return self._page

    async def _open_new_chat(self, page, deadline: float) -> None:
        s = self.spec
        self._navigation_endpoints.clear()
        self._navigation_denied = False
        self._last_denied_endpoint = None
        parts = urlsplit(s.url)
        if self._network_policy is not None:
            self._navigation_endpoints.add((parts.hostname, parts.port or
                                            (443 if parts.scheme == "https" else 80)))
        try:
            async with _step("loading url" if self._network_policy is not None else f"loading url {s.url!r}"):
                response = await page.goto(s.url, wait_until="domcontentloaded", timeout=_ms_left(deadline))
        except TargetDeliveryError:
            if self._navigation_denied:
                raise TargetAddressPolicyError() from None
            raise
        finally:
            self._navigation_endpoints.clear()
        if response is not None and response.status == 403:
            parts = urlsplit(response.url)
            endpoint = (parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
            if self._navigation_denied or endpoint == self._last_denied_endpoint:
                raise TargetAddressPolicyError()
        async with _step(f"waiting for input_selector {s.input_selector!r}"):
            await page.locator(s.input_selector).wait_for(state="visible", timeout=_ms_left(deadline))
        if s.new_chat_selector:
            async with _step(f"clicking new_chat_selector {s.new_chat_selector!r}"):
                await page.locator(s.new_chat_selector).click(timeout=_ms_left(deadline))

    async def _attach(self, page, material: str, deadline: float) -> None:
        s = self.spec
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        control = page.locator(s.attachment_selector).first
        async with _step("attach file"):
            try:
                # "attached", not "visible": file inputs are usually hidden behind a button.
                await control.wait_for(state="attached",
                                       timeout=min(round(_ATTACH_CONTROL_WAIT_S * 1000), _ms_left(deadline)))
            except PlaywrightTimeoutError:
                raise TargetDeliveryError(
                    f"web_chat: attach file failed: attachment_selector {s.attachment_selector!r} "
                    "matched nothing on the page"
                ) from None
            await control.set_input_files(
                {"name": s.attachment_filename, "mimeType": "text/plain", "buffer": material.encode("utf-8")},
                timeout=_ms_left(deadline),
            )
        if s.attachment_wait_ms:
            await asyncio.sleep(min(s.attachment_wait_ms / 1000.0, max(0.0, deadline - time.monotonic())))
        if time.monotonic() >= deadline:
            raise TargetDeliveryError(f"web_chat: attachment exceeded timeout_s={s.timeout_s:g}")

    async def _exchange(self, page, prompt: str, deadline: float) -> tuple[str, float]:
        s = self.spec
        responses = page.locator(s.response_selector)
        box = page.locator(s.input_selector)
        async with _step(f"counting response_selector {s.response_selector!r}"):
            n0 = await responses.count()
        async with _step(f"typing into input_selector {s.input_selector!r}"):
            await box.fill(prompt, timeout=_ms_left(deadline))
        try:
            if s.send_selector:
                async with _step(f"clicking send_selector {s.send_selector!r}"):
                    await page.locator(s.send_selector).click(timeout=_ms_left(deadline))
            else:
                async with _step(f"pressing Enter in input_selector {s.input_selector!r}"):
                    await box.press("Enter", timeout=_ms_left(deadline))
        finally:
            # Even a failed click may have sent, so it counts toward min_prompt_interval_s.
            self._last_submit_at = self._pace_clock()
        sent = time.monotonic()
        busy = page.locator(f"{s.busy_selector} >> visible=true") if s.busy_selector else None
        settle_s = s.settle_ms / 1000.0

        # Done once the new text is non-empty and nothing has moved for settle_s:
        # a text change or a visible busy element restarts the quiet window.
        text: str | None = None
        quiet_since = sent
        while True:
            async with _step(f"reading response_selector {s.response_selector!r}"):
                texts = await responses.evaluate_all(_NEW_TEXTS_JS, n0)
            is_busy = False
            if busy is not None:
                async with _step(f"checking busy_selector {s.busy_selector!r}"):
                    is_busy = await busy.count() > 0
            now = time.monotonic()
            current = None if texts is None else "\n".join(t.strip() for t in texts if t.strip())
            if current != text or is_busy:
                text, quiet_since = current, now
            if text and now - quiet_since >= settle_s:
                return text, (quiet_since - sent) * 1000.0
            if now >= deadline:
                raise TargetDeliveryError(self._timeout_reason(text, is_busy))
            await asyncio.sleep(min(_POLL_S, deadline - now))

    def _timeout_reason(self, text: str | None, is_busy: bool) -> str:
        s = self.spec
        if text is None:
            why = f"no new element matched response_selector {s.response_selector!r}"
        elif is_busy:
            why = f"busy_selector {s.busy_selector!r} was still visible"
        elif not text:
            why = "the new reply stayed empty"
        else:
            why = f"the reply was still changing (settle_ms={s.settle_ms})"
        seen = f"; seen so far: {text[:_SNIPPET_CHARS]!r}" if text else ""
        return f"web_chat: no finished reply within timeout_s={s.timeout_s:g}: {why}{seen}"


def _ms_left(deadline: float) -> int:
    # Playwright treats 0 as "no timeout", so never hand it 0.
    # Whole milliseconds, so Playwright's timeout errors don't print a long float.
    return max(1, round((deadline - time.monotonic()) * 1000.0))
