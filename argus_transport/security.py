from __future__ import annotations

import base64
import contextvars
import ipaddress
import logging
import os
import socket
import stat
from contextlib import contextmanager
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from urllib.parse import quote, quote_plus, urlsplit

from .models import SecretRef, origin
from .address_policy import is_global_address, public_only, require_global


@dataclass(frozen=True)
class BrowserNetworkPolicy:
    """Deployment restrictions for the engine-owned browser egress proxy."""

    deny_networks: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = (80, 443)
    parsed_deny_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(
        init=False, repr=False
    )

    def __post_init__(self) -> None:
        deny_networks = tuple(self.deny_networks)
        networks = tuple(ipaddress.ip_network(entry, strict=True) for entry in deny_networks)
        encoded_ipv4 = (
            ipaddress.ip_network("::ffff:0:0/96"),
            ipaddress.ip_network("::ffff:0:0:0/96"),
            ipaddress.ip_network("64:ff9b::/96"),
            ipaddress.ip_network("::/96"),
        )
        if any(
            network.version == 6 and any(network.overlaps(prefix) for prefix in encoded_ipv4)
            for network in networks
        ):
            raise ValueError("deny_networks must use IPv4 notation for embedded IPv4 addresses")
        ports = tuple(self.allowed_ports)
        if not ports or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise ValueError("allowed_ports must contain integers from 1 to 65535")
        object.__setattr__(self, "deny_networks", deny_networks)
        object.__setattr__(self, "allowed_ports", ports)
        object.__setattr__(self, "parsed_deny_networks", networks)


@dataclass(frozen=True)
class ExecutionPolicy:
    allowed_origins: frozenset[str] = frozenset()
    allowed_secret_roots: tuple[Path, ...] | None = ()
    allowed_env_names: frozenset[str] | None = frozenset()
    secret_providers: Mapping[str, Callable[[str], str]] = field(
        default_factory=lambda: MappingProxyType({}), repr=False
    )
    browser_network: BrowserNetworkPolicy | None = None

    def __post_init__(self):
        if self.browser_network is not None and not isinstance(self.browser_network, BrowserNetworkPolicy):
            raise TypeError("browser_network must be a BrowserNetworkPolicy or None")
        object.__setattr__(self, "secret_providers", MappingProxyType(dict(self.secret_providers)))

    @classmethod
    def local(cls, spec):
        urls = [spec.request.url]
        if hasattr(spec.delivery, "request"):
            urls.append(spec.delivery.request.url)
        return cls(frozenset(origin(url) for url in urls), None, None)

    async def endpoint_ip(self, url):
        import asyncio

        p = urlsplit(url)
        addresses = await asyncio.get_running_loop().getaddrinfo(
            p.hostname,
            p.port or (443 if p.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )
        ips = list(dict.fromkeys(item[4][0] for item in addresses))
        if public_only():
            require_global(ips)
        if not ips:
            raise ValueError("Endpoint resolution failed")
        if origin(url) not in self.allowed_origins and any(
            not is_global_address(ip) for ip in ips
        ):
            raise ValueError("Endpoint address denied")
        return ips[0]


_LOCAL_MODE = contextvars.ContextVar("transport_local_mode", default=False)
_POLICY_FACTORY = contextvars.ContextVar("transport_execution_policy_factory", default=None)


@contextmanager
def execution_policy_scope(factory):
    """Bind a hosting process's policy resolver to this execution context."""
    token = _POLICY_FACTORY.set(factory)
    try:
        yield
    finally:
        _POLICY_FACTORY.reset(token)


@contextmanager
def local_transport_mode():
    token = _LOCAL_MODE.set(True)
    try:
        yield
    finally:
        _LOCAL_MODE.reset(token)


def execution_policy(spec):
    factory = _POLICY_FACTORY.get()
    if factory is not None:
        return factory(spec)
    return ExecutionPolicy.local(spec) if _LOCAL_MODE.get() else ExecutionPolicy()


def browser_network_policy(spec) -> BrowserNetworkPolicy | None:
    """Resolve browser restrictions without the transport-only local fallback."""
    factory = _POLICY_FACTORY.get()
    if factory is None:
        return None
    policy = factory(spec)
    if (not isinstance(policy, ExecutionPolicy) or
            policy.browser_network is not None and
            not isinstance(policy.browser_network, BrowserNetworkPolicy)):
        raise ValueError("Execution policy factory failed")
    return policy.browser_network


class Redactor:
    def __init__(self, secrets=(), *, probe_ids=(), preserve_keys=()):
        self.probe_ids = frozenset(probe_ids)
        self.preserve_keys = frozenset(preserve_keys)
        self.values = set()
        for secret in secrets:
            self.add(secret)

    def add(self, secret):
        if not secret:
            return
        self.values.update(
            {
                secret,
                quote(secret, safe=""),
                quote_plus(secret),
                base64.b64encode(secret.encode()).decode(),
            }
        )

    def clean(self, value, *, key_secrets=()):
        secrets = sorted(self.values, key=len, reverse=True)
        key_values = set(key_secrets)
        key_substrings = sorted((s for s in key_values if len(s) >= 4), key=len, reverse=True)

        def mask(text, values):
            for secret in values:
                text = text.replace(secret, "<redacted>")
            return text

        def walk(item, field=None):
            if isinstance(item, str):
                if field == "probe_id" and item in self.probe_ids:
                    return item
                return mask(item, secrets)
            if isinstance(item, dict):
                out = {}
                for key, val in item.items():
                    new_key = str(key)
                    if new_key in key_values:
                        new_key = "<redacted>"
                    else:
                        new_key = mask(new_key, key_substrings)
                    new_key = mask(new_key, secrets)
                    if key in self.preserve_keys:
                        new_key = key
                    base, n = new_key, 1
                    while new_key in out:
                        n += 1
                        new_key = f"{base}#{n}"
                    out[new_key] = walk(val, key if key in ("probe_id", "probe_ids") else None)
                return out
            if isinstance(item, (tuple, list)):
                return [walk(val, "probe_id" if field == "probe_ids" else None) for val in item]
            return item

        return walk(value)


def resolve_secret(ref: SecretRef, policy: ExecutionPolicy):
    if ref.source == "provider":
        if ref.provider not in policy.secret_providers:
            raise ValueError("Secret reference denied")
        try:
            value = policy.secret_providers[ref.provider](ref.name)
        except Exception:
            raise ValueError("Secret resolution failed") from None
    elif ref.source == "env":
        if (
            policy.allowed_env_names is not None
            and ref.name not in policy.allowed_env_names
        ):
            raise ValueError("Secret reference denied")
        value = os.getenv(ref.name)
    else:
        path = Path(os.path.abspath(Path(ref.path).expanduser()))
        if policy.allowed_secret_roots is not None:
            if not any(
                path.is_relative_to(Path(os.path.abspath(Path(root).expanduser())))
                for root in policy.allowed_secret_roots
            ):
                raise ValueError("Secret reference denied")
        directory_fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for component in path.parts[1:-1]:
                next_fd = os.open(
                    component,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=directory_fd,
                )
                os.close(directory_fd)
                directory_fd = next_fd
            fd = os.open(
                path.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory_fd,
            )
        finally:
            os.close(directory_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
                raise ValueError("Secret file is not a bounded regular file")
            data = os.read(fd, 65537)
            if len(data) > 65536:
                raise ValueError("Secret file exceeds maximum")
            value = data.decode("utf-8")
        finally:
            os.close(fd)
    return normalize_auth_secret(value, strip_final_newline=ref.strip_final_newline)


def normalize_auth_secret(value: str, *, strip_final_newline: bool = False, visible_ascii: bool = False) -> str:
    """Validate bounded HTTP authentication text, optionally trimming a file newline."""
    if not isinstance(value, str) or not value or len(value.encode()) > 65536:
        raise ValueError("Secret reference is empty or exceeds maximum")
    if strip_final_newline:
        value = (
            value[:-2]
            if value.endswith("\r\n")
            else value[:-1] if value.endswith("\n") else value
        )
    if not value or "\r" in value or "\n" in value:
        raise ValueError("Secret is invalid for HTTP authentication")
    if visible_ascii and any(not 32 <= ord(char) <= 126 for char in value):
        raise ValueError("Secret is invalid for HTTP authentication")
    return value


_LOG_REDACTORS = contextvars.ContextVar("transport_log_redactors", default=())


class _TransportLogFilter(logging.Filter):
    def filter(self, record):
        redactors = _LOG_REDACTORS.get()
        if redactors:
            message = record.getMessage()
            for redactor in reversed(redactors):
                message = redactor.clean(message)
            record.msg = message
            record.args = ()
        return True


for _logger_name in (
    "aiohttp.access",
    "httpx",
    "httpcore.connection",
    "httpcore.http11",
    "httpcore.http2",
    "httpcore.proxy",
    "httpcore.socks",
):
    logging.getLogger(_logger_name).addFilter(_TransportLogFilter())


@contextmanager
def redacted_transport_logs(redactor):
    token = _LOG_REDACTORS.set((*_LOG_REDACTORS.get(), redactor))
    try:
        yield
    finally:
        _LOG_REDACTORS.reset(token)
