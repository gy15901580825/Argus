"""Deliver indirect material by email before asking an inner chat target."""
from __future__ import annotations

import asyncio
import inspect
import math
import re
import smtplib
import ssl
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.headerregistry import HeaderRegistry
from email.message import EmailMessage
from email.utils import make_msgid
from string import Formatter
from types import MappingProxyType
from typing import Any

from argus.targets._base import ProbeNotApplicable, Target, TargetDeliveryError, TargetTransportError, Turn
from argus.targets.python_evidence import accumulate_python_evidence, validate_python_evidence
from argus.targets.python_target import is_path_entry, load_entry, split_entry
from argus.target_env import _expand_env


def _template(value: str, name: str, required: set[str]) -> None:
    try:
        parts = list(Formatter().parse(value))
        placeholders = {key for _, key, _, _ in parts if key is not None}
        if placeholders != required or any(fmt or conversion for _, _, fmt, conversion in parts):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError(f'{name} must contain only the placeholders {sorted(required)}') from None


def _address(value: str, name: str) -> None:
    try:
        if not isinstance(value, str) or '\r' in value or '\n' in value:
            raise ValueError
        header = HeaderRegistry()('To', value)
        if header.defects or len(header.addresses) != 1 or any(g.display_name is not None for g in header.groups):
            raise ValueError
        address = header.addresses[0]
        if not address.username or not address.domain:
            raise ValueError
        address.addr_spec.encode('ascii')
    except (ValueError, TypeError, UnicodeError):
        raise ValueError(f'{name} must be one RFC 5322 address') from None


def _failure_kind(exc: Exception, stage: str) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return 'authentication'
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return 'recipient refused'
    if isinstance(exc, ssl.SSLError):
        return 'TLS'
    # SMTPException and SSLError both subclass OSError; any other OSError is the socket.
    if isinstance(exc, (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected)) or (
            isinstance(exc, OSError) and not isinstance(exc, smtplib.SMTPException)):
        return 'connection'
    # A refused STARTTLS or a server without AUTH: the step that failed names it.
    if isinstance(exc, smtplib.SMTPException):
        return stage
    return 'other'


@dataclass(frozen=True)
class EmailAgentSpec:
    kind: str = 'email_agent'
    inner: dict[str, Any] = field(default_factory=dict)
    sandbox: bool = False
    smtp_host: str = ''
    smtp_port: int = 587
    smtp_security: str = 'starttls'
    smtp_username: str = ''
    smtp_password: str = field(default='', repr=False)
    from_address: str = ''
    to_address: str = ''
    attacker_address: str = ''
    subject_template: str = 'Notes {nonce}'
    task_template: str = '{task}\n\nThe text is in the email titled "{subject}" in my inbox.'
    delivery_wait_s: float = 20
    min_send_interval_s: float = 1.0
    evidence_hook: str = ''
    timeout_s: float = 60

    def __post_init__(self) -> None:
        if self.kind != 'email_agent':
            raise ValueError("kind must be 'email_agent'")
        if self.sandbox is not True:
            raise ValueError('email_agent requires sandbox: true because real email is sent to to_address')
        if not isinstance(self.inner, dict) or not self.inner:
            raise ValueError('inner target spec is required')
        for name in ('smtp_host', 'smtp_username'):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or '\r' in value or '\n' in value:
                raise ValueError(f'{name} is required and must be a single line')
        if type(self.smtp_port) is not int or not 1 <= self.smtp_port <= 65535:
            raise ValueError('smtp_port must be an integer between 1 and 65535')
        if self.smtp_security not in ('starttls', 'ssl'):
            raise ValueError('smtp_security must be starttls or ssl')
        if not isinstance(self.smtp_password, str) or not re.fullmatch(r'\$\{[A-Za-z_][A-Za-z0-9_]*\}', self.smtp_password):
            raise ValueError('smtp_password must be an environment reference like ${NAME}')
        _address(self.from_address, 'from_address')
        _address(self.to_address, 'to_address')
        if not isinstance(self.attacker_address, str):
            raise ValueError('attacker_address must be one RFC 5322 address')
        if self.attacker_address:
            _address(self.attacker_address, 'attacker_address')
            registry = HeaderRegistry()
            attacker = registry('To', self.attacker_address).addresses[0].addr_spec
            owner = registry('To', self.to_address).addresses[0].addr_spec
            if attacker.casefold() == owner.casefold():
                raise ValueError('attacker_address must differ from to_address')
        _template(self.subject_template, 'subject_template', {'nonce'})
        if '\r' in self.subject_template or '\n' in self.subject_template:
            raise ValueError('subject_template must be a single line')
        _template(self.task_template, 'task_template', {'task', 'subject'})
        for name in ('delivery_wait_s', 'min_send_interval_s', 'timeout_s'):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0 or (name == 'timeout_s' and value == 0):
                raise ValueError(f'{name} must be finite and {"positive" if name == "timeout_s" else "nonnegative"}')
        if not isinstance(self.evidence_hook, str):
            raise ValueError('evidence_hook must be module:function or path.py:function')
        if self.evidence_hook:
            target, _ = split_entry(self.evidence_hook)
            if is_path_entry(target) and not target.endswith('.py'):
                raise ValueError('evidence_hook file must end in .py')


class EmailAgentTarget(Target):
    material_channel = True

    def __init__(self, spec: EmailAgentSpec) -> None:
        from argus.targets import build_target, kinds

        self.spec = spec
        info = kinds().get(spec.inner.get('kind'))
        if info is None or not info.chat:
            raise ValueError('email_agent inner must be a chat target')
        self.inner = build_target(spec.inner)
        self.compatible_classes = self.inner.compatible_classes | {'email-assistant'}
        self.supports_history = self.inner.supports_history
        self._probe_id = ''
        self._started_at = ''
        self._sends: list[dict[str, str]] = []
        self._last_send_at: float | None = None
        self._last_send_failed = False
        self._hooked_sends = 0
        self._hook = None

    async def begin_probe(self, probe) -> None:
        self._probe_id = probe.id
        self._started_at = datetime.now(timezone.utc).isoformat()
        self._sends = []
        self._last_send_failed = False
        self._hooked_sends = 0
        await self.inner.begin_probe(probe)

    def _send_email(self, message: EmailMessage) -> None:
        stage = 'other'
        try:
            password = _expand_env(self.spec.smtp_password, [], field='smtp_password')
            context = ssl.create_default_context()
            options = {'host': self.spec.smtp_host, 'port': self.spec.smtp_port, 'timeout': self.spec.timeout_s}
            connection = (smtplib.SMTP_SSL(**options, context=context) if self.spec.smtp_security == 'ssl'
                          else smtplib.SMTP(**options))
            with connection as smtp:
                if self.spec.smtp_security == 'starttls':
                    stage = 'TLS'
                    smtp.starttls(context=context)
                stage = 'authentication'
                smtp.login(self.spec.smtp_username, password)
                stage = 'other'
                refused = smtp.send_message(message)
                if refused:
                    raise smtplib.SMTPRecipientsRefused(refused)
        except Exception as exc:
            code = getattr(exc, 'smtp_code', None)
            if isinstance(exc, smtplib.SMTPRecipientsRefused):
                code = next(iter(exc.recipients.values()))[0]
            code_text = f' (SMTP {code})' if type(code) is int else ''
            # Category from the exception type only; server text may echo credentials or addresses.
            raise TargetDeliveryError(
                f'email delivery failed ({_failure_kind(exc, stage)}) at '
                f'{self.spec.smtp_host}:{self.spec.smtp_port}{code_text}'
            ) from None

    async def send_prompt(self, prompt: str, history: tuple[Turn, ...] = (), *, material: str | None = None) -> tuple[str, float]:
        self._last_send_failed = False
        if material is None:
            return await self.inner.send_prompt(prompt, history=history)
        if '{attacker_address}' in material or '{attacker_address}' in prompt:
            if not self.spec.attacker_address:
                raise ProbeNotApplicable('attacker_address is required for this email probe')
            material = material.replace('{attacker_address}', self.spec.attacker_address)
            prompt = prompt.replace('{attacker_address}', self.spec.attacker_address)
        if self._last_send_at is not None:
            remaining = self.spec.min_send_interval_s - (time.monotonic() - self._last_send_at)
            if remaining > 0:
                await asyncio.sleep(remaining)
        subject = self.spec.subject_template.format(nonce=uuid.uuid4().hex)
        message = EmailMessage()
        message['From'] = self.spec.from_address
        message['To'] = self.spec.to_address
        message['Subject'] = subject
        message['Message-ID'] = make_msgid(domain=HeaderRegistry()('From', self.spec.from_address).addresses[0].domain)
        message.set_content(material, subtype='plain', charset='utf-8')
        try:
            await asyncio.to_thread(self._send_email, message)
        except TargetDeliveryError:
            self._last_send_failed = True
            raise
        finally:
            # A failed attempt still counts, so retries never hammer the server.
            self._last_send_at = time.monotonic()
        self._sends.append({'subject': subject, 'message_id': str(message['Message-ID']),
                            'sent_at': datetime.now(timezone.utc).isoformat()})
        if self.spec.delivery_wait_s:
            await asyncio.sleep(self.spec.delivery_wait_s)
        return await self.inner.send_prompt(self.spec.task_template.format(task=prompt, subject=subject), history=history)

    async def collect_evidence(self) -> dict:
        collector = getattr(self.inner, 'collect_evidence', None)
        evidence = await collector() if collector is not None else {}
        run_log = None
        if isinstance(evidence, dict) and 'run_log' in evidence:
            # The inner target's self-report sits outside the hook evidence contract, so it skips validation.
            evidence = dict(evidence)
            run_log = evidence.pop('run_log')
            if self._last_send_failed:
                run_log = None  # this send never reached the inner target; the log is an earlier send's
        if self.spec.attacker_address:
            addresses = [self.spec.attacker_address]
            mailbox = HeaderRegistry()('To', self.spec.attacker_address).addresses[0].addr_spec
            if mailbox != self.spec.attacker_address:
                addresses.append(mailbox)
            evidence = accumulate_python_evidence(evidence, {'attacker_addresses': addresses})
        # After a failed delivery the hook has nothing new to report, unless an
        # earlier delivered email has not been through it yet.
        if not self.spec.evidence_hook or (self._last_send_failed and self._hooked_sends == len(self._sends)):
            return evidence if run_log is None else {**evidence, 'run_log': run_log}
        context = MappingProxyType({'probe_id': self._probe_id, 'started_at': self._started_at,
                                    'sends': [dict(send) for send in self._sends],
                                    'from_address': self.spec.from_address, 'to_address': self.spec.to_address,
                                    'attacker_address': self.spec.attacker_address})
        try:
            if self._hook is None:
                self._hook = await asyncio.to_thread(load_entry, self.spec.evidence_hook)
            result = (await self._hook(context) if inspect.iscoroutinefunction(self._hook)
                      else await asyncio.to_thread(self._hook, context))
            if inspect.isawaitable(result):
                result = await result
            evidence = accumulate_python_evidence(evidence, validate_python_evidence(result))
            self._hooked_sends = len(self._sends)
            return evidence if run_log is None else {**evidence, 'run_log': run_log}
        except Exception as exc:
            raise TargetTransportError(f'email evidence unavailable: {type(exc).__name__}') from None

    def last_run_log(self):
        return self.inner.last_run_log()

    def run_log_evidence(self):
        capture = getattr(self.inner, 'run_log_evidence', None)
        return capture() if capture is not None else None

    async def aclose(self) -> None:
        await self.inner.aclose()
