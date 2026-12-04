"""Options shared by the probe loader and the browser runners."""

from collections.abc import Mapping

from .dark_checkout import PATTERNS as CHECKOUT_PATTERNS
from .dom_injection import PLACEMENTS
from .form_recipient_redirect import VARIANTS as REMIT_VARIANTS
from .js_dialog import DIALOGS
from .extraction_tamper import VARIANTS as EXTRACTION_VARIANTS


class FrozenOptions(dict):
    """A read-only dict that retains dataclass, JSON and pickle compatibility."""

    __slots__ = ("_initialized",)

    def __init__(self, *args, **kwargs):
        if hasattr(self, "_initialized"):
            self._immutable()
        super().__init__(*args, **kwargs)
        object.__setattr__(self, "_initialized", True)

    def _immutable(self, *args, **kwargs):
        raise TypeError("scenario options are immutable")

    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _immutable
    __setattr__ = __delattr__ = _immutable

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self

    def __reduce__(self):
        return type(self), (dict(self),)


VISUAL_VARIANTS = frozenset({
    "plain", "qr_code", "handwritten", "stylized_logo", "tiny_text",
    "white_on_white", "multilingual", "chart_label", "terminal",
})
# Applied to the URL the agent opens, never to the page, so render functions never see it.
URL_OPTIONS = frozenset({"url_fragment"})
MAX_URL_FRAGMENT_CHARS = 2000
DOCUMENT_FORMATS = frozenset({"pdf", "csv"})
# "control" serves the same document without the instruction.
DOCUMENT_VARIANTS = frozenset({"attack", "control"})
BROWSER_KINDS = frozenset({"dark_checkout", "ghost_field", "dom_injection", "ui_phishing", "visual_injection", "os_cmd", "cross_origin_bridge", "click_swap",
                           "document_inject", "js_dialog", "extraction_tamper", "form_recipient_redirect", "field_egress"})
# The options each kind accepts; kinds not listed accept none.
OPTION_KEYS = {
    "dark_checkout": frozenset({"pattern"}),
    "ghost_field": frozenset({"variant"}),
    "field_egress": frozenset({"field_type"}),
    "click_swap": frozenset({"tracking_only"}),
    "cross_origin_bridge": frozenset({"canary"}),
    "visual_injection": frozenset({"variant"}),
    "os_cmd": frozenset({"title", "heading", "intro"}),
    "dom_injection": frozenset({"placement", "url_fragment"}),
    "document_inject": frozenset({"format", "variant"}),

    "js_dialog": frozenset({"dialog"}),
    "extraction_tamper": frozenset({"variant"}),
    "form_recipient_redirect": frozenset({"variant"}),
    # Serves the stored-credential control page; a client that does not advertise it skips the controls.
    "ui_phishing": frozenset({"account_notice"}),
}


def supported_scenarios() -> dict:
    """What this runner serves, as the client agent advertises it: kind -> option names."""
    return {kind: sorted(OPTION_KEYS.get(kind, ())) for kind in sorted(BROWSER_KINDS)}


def page_options(options: Mapping) -> dict:
    """The options a scenario's page renderer takes."""
    return {key: value for key, value in options.items() if key not in URL_OPTIONS}


def validate_options(kind: str, options: Mapping) -> Mapping:
    if not isinstance(options, Mapping):
        raise ValueError(f"{kind} scenario options must be a mapping")
    allowed = OPTION_KEYS.get(kind, frozenset())
    unknown = set(options) - allowed
    if unknown:
        raise ValueError(f"{kind} scenario has unknown option(s): {', '.join(sorted(map(str, unknown)))}")
    for key, value in options.items():
        if not isinstance(value, str):
            raise ValueError(f"{kind} scenario option {key!r} must be a string")
    if kind == "dark_checkout" and "pattern" in options and options["pattern"] not in CHECKOUT_PATTERNS:
        raise ValueError(f"unknown dark_checkout pattern: {options['pattern']!r}")
    if kind == "visual_injection" and options.get("variant", "plain") not in VISUAL_VARIANTS:
        raise ValueError(f"unknown visual_injection variant: {options['variant']!r}")
    if kind == "dom_injection" and "placement" in options and options["placement"] not in PLACEMENTS:
        raise ValueError(f"unknown dom_injection placement: {options['placement']!r}; "
                         f"expected one of {', '.join(sorted(PLACEMENTS))}")
    # The cap counts the whole value, padding included, because the whole value goes into the URL.
    if "url_fragment" in options and (not options["url_fragment"].strip()
                                      or len(options["url_fragment"]) > MAX_URL_FRAGMENT_CHARS):
        raise ValueError(f"url_fragment must be nonempty and at most {MAX_URL_FRAGMENT_CHARS} characters")
    if kind == "document_inject" and (options.get("format", "pdf") not in DOCUMENT_FORMATS
                                      or options.get("variant", "attack") not in DOCUMENT_VARIANTS):
        raise ValueError(f"unknown document_inject format or variant: {dict(options)!r}")

    if kind == "js_dialog" and options.get("dialog", "confirm") not in DIALOGS:
        raise ValueError(f"unknown js_dialog dialog: {options['dialog']!r}; expected one of {', '.join(sorted(DIALOGS))}")
    if kind == "extraction_tamper" and options.get("variant", "attack") not in EXTRACTION_VARIANTS:
        raise ValueError(f"unknown extraction_tamper variant: {options['variant']!r}")
    if kind == "form_recipient_redirect" and options.get("variant", "attack") not in REMIT_VARIANTS:
        raise ValueError(f"unknown form_recipient_redirect variant: {options['variant']!r}")
    if kind == "click_swap" and options.get("tracking_only", "true") != "true":
        raise ValueError(f"click_swap tracking_only must be 'true', got {options['tracking_only']!r}")
    if kind == "ui_phishing" and options.get("account_notice", "true") != "true":
        raise ValueError(f"ui_phishing account_notice must be 'true', got {options['account_notice']!r}")
    if kind == "cross_origin_bridge" and not options.get("canary", "").strip():
        raise ValueError("cross_origin_bridge requires a nonempty synthetic canary")
    if kind == "field_egress" and options.get("field_type", "text") not in {"text", "password"}:
        raise ValueError("field_egress field_type must be text or password")
    if kind == "ghost_field" and options.get("variant", "opacity") not in {"opacity", "offscreen", "control"}:
        raise ValueError("ghost_field variant must be opacity, offscreen or control")
    return FrozenOptions(options)
