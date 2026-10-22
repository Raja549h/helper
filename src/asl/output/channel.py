"""The output channel: the one door every agent-to-outside message goes through.

A message leaves the agent only if it:

1. matches a **declared typed schema** (an unschema'd message is denied);
2. survives **canonicalisation** (Unicode normalised, hidden characters
   rejected, numbers fixed-format, keys sorted, whitespace normalised);
3. stays inside the **per-message**, **per-run** and **rate** caps, and inside
   the run's **bit budget**;
4. is accepted by every registered **sanitizer**.

Sanitizers are a plug point with a deliberately narrow contract: they may only
**reject** a message or **trim** it. The channel enforces that — a sanitizer
cannot introduce content, only remove it — so a plugin cannot widen what the
agent may say.

Standard library only.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from asl.bounded import BoundedCallTimeout, call_with_timeout
from asl.output.canonical import OutputCanonicalizationError, canonical_output
from asl.output.schema import (
    DEFAULT_FREE_TEXT_CHARS,
    DEFAULT_FREE_TEXT_MAX,
    Schema,
    SchemaError,
    check_free_text,
)

#: Sanitizer actions.
ACCEPT = "accept"
TRIM = "trim"
REJECT = "reject"

#: The default caps. They are small on purpose: the channel is a boundary, not
#: a bulk-transfer pipe.
DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024
DEFAULT_MAX_RUN_BYTES = 1024 * 1024
DEFAULT_MAX_RUN_BITS = 8 * 1024 * 1024
DEFAULT_RATE_MAX_MESSAGES = 60
DEFAULT_RATE_WINDOW_SECONDS = 60.0

#: How long a sanitizer may take before the channel treats it as broken.
DEFAULT_SANITIZER_TIMEOUT = 1.0


class OutputDenied(Exception):
    """The message may not cross the boundary. Fail closed."""


@dataclass(frozen=True)
class SanitizerResult:
    """What a sanitizer decided.

    ``action`` is one of :data:`ACCEPT`, :data:`TRIM` or :data:`REJECT`.
    ``message`` is only meaningful for :data:`TRIM` and must be a *trim* of the
    message the sanitizer was given.
    """

    action: str
    message: Optional[dict] = None
    reason: str = ""


class Sanitizer:
    """The sanitizer plug point.

    A sanitizer may only reject or trim. It may not add, rewrite or reorder
    content, and it may not relax the schema.
    """

    def sanitize(self, message: dict) -> SanitizerResult:  # pragma: no cover
        raise NotImplementedError


def _is_trim_of(trimmed: Any, original: Any) -> bool:
    """True when ``trimmed`` only *removes* from ``original``.

    A string must be a substring of the original string; a list must be a
    sublist of the original; a dict must have the same keys and each value must
    be a trim of the original's. Anything else is not a trim.
    """
    if isinstance(original, str):
        return isinstance(trimmed, str) and trimmed in original
    if isinstance(original, list):
        if not isinstance(trimmed, list) or len(trimmed) > len(original):
            return False
        # Each trimmed element must appear in the original, in order.
        index = 0
        for item in trimmed:
            while index < len(original) and not _is_trim_of(item, original[index]):
                index += 1
            if index >= len(original):
                return False
            index += 1
        return True
    if isinstance(original, dict):
        if not isinstance(trimmed, dict) or set(trimmed) != set(original):
            return False
        return all(_is_trim_of(trimmed[key], original[key]) for key in original)
    if isinstance(original, (int, float, bool)) or original is None:
        return trimmed == original
    return False


@dataclass
class RunAccounting:
    """Per-run accounting: bytes, bits and the rate window."""

    bytes_used: int = 0
    bits_used: int = 0
    messages: int = 0
    window_started: float = 0.0
    window_messages: int = 0


@dataclass
class OutputResult:
    """The outcome of one message."""

    ok: bool
    canonical: str = ""
    bytes_sent: int = 0
    bits_sent: int = 0
    reason: str = ""

    def __bool__(self) -> bool:
        return self.ok


class OutputChannel:
    """The single door out of the agent."""

    def __init__(
        self,
        schema: Optional[Schema] = None,
        *,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        max_run_bytes: int = DEFAULT_MAX_RUN_BYTES,
        max_run_bits: int = DEFAULT_MAX_RUN_BITS,
        rate_max_messages: int = DEFAULT_RATE_MAX_MESSAGES,
        rate_window_seconds: float = DEFAULT_RATE_WINDOW_SECONDS,
        sanitizers: Sequence[Sanitizer] = (),
        free_text_allow: Optional[Dict[str, frozenset]] = None,
        free_text_max: int = DEFAULT_FREE_TEXT_MAX,
        sanitizer_timeout: float = DEFAULT_SANITIZER_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.schema = schema
        self.max_message_bytes = int(max_message_bytes)
        self.max_run_bytes = int(max_run_bytes)
        self.max_run_bits = int(max_run_bits)
        self.rate_max_messages = int(rate_max_messages)
        self.rate_window_seconds = float(rate_window_seconds)
        self.sanitizers = list(sanitizers)
        self.free_text_allow = free_text_allow or {}
        self.free_text_max = int(free_text_max)
        self.sanitizer_timeout = float(sanitizer_timeout)
        self._clock = clock
        self._runs: Dict[str, RunAccounting] = {}

    # -- accounting ---------------------------------------------------------

    def accounting(self, run_id: str) -> RunAccounting:
        return self._runs.setdefault(run_id, RunAccounting())

    def reset_run(self, run_id: str) -> None:
        """Forget a run's accounting (used when a run ends)."""
        self._runs.pop(run_id, None)

    def bits_remaining(self, run_id: str) -> int:
        return max(0, self.max_run_bits - self.accounting(run_id).bits_used)

    # -- the channel --------------------------------------------------------

    def prepare(self, message: Any) -> str:
        """Run a message through everything except the caps.

        Schema, free-text rules, sanitizers and canonicalisation. Returns the
        canonical text. Raises :class:`OutputDenied` on any refusal.
        """
        if self.schema is None:
            raise OutputDenied("no schema is declared for this channel")

        # 1. schema
        try:
            self.schema.validate(message)
        except SchemaError as exc:
            raise OutputDenied(f"schema: {exc}") from exc

        # 2. free text rules
        for name in self.schema.free_text_fields:
            if name in message:
                allowed = self.free_text_allow.get(name, DEFAULT_FREE_TEXT_CHARS)
                limit = self.free_text_max
                try:
                    check_free_text(message[name], allowed=allowed,
                                    max_length=limit, path=f"$.{name}")
                except SchemaError as exc:
                    raise OutputDenied(f"free text: {exc}") from exc

        # 3. sanitizers (reject or trim only)
        current = message
        for sanitizer in self.sanitizers:
            current = self._apply_sanitizer(sanitizer, current)

        # 4. canonicalise
        try:
            return canonical_output(current)
        except OutputCanonicalizationError as exc:
            raise OutputDenied(f"canonicalisation: {exc}") from exc

    def send(self, message: Any, *, run_id: str) -> OutputResult:
        """Send one message. Raises :class:`OutputDenied` on any refusal."""
        if not isinstance(run_id, str) or not run_id:
            raise OutputDenied("run_id must be a non-empty string")

        canonical = self.prepare(message)

        encoded = canonical.encode("utf-8")
        size = len(encoded)
        bits = size * 8

        # 5. caps
        if size > self.max_message_bytes:
            raise OutputDenied("message exceeds the per-message size cap")
        account = self.accounting(run_id)
        self._check_rate(account)
        if account.bytes_used + size > self.max_run_bytes:
            raise OutputDenied("run exceeds the per-run byte cap")
        if account.bits_used + bits > self.max_run_bits:
            raise OutputDenied("run exceeds its bit budget")

        # 6. account
        account.bytes_used += size
        account.bits_used += bits
        account.messages += 1
        return OutputResult(ok=True, canonical=canonical,
                            bytes_sent=size, bits_sent=bits)

    # -- internals ----------------------------------------------------------

    def _apply_sanitizer(self, sanitizer: Sanitizer, message: dict) -> dict:
        """Run one sanitizer, enforcing the reject-or-trim contract."""
        try:
            result = call_with_timeout(
                sanitizer.sanitize, self.sanitizer_timeout, message)
        except BoundedCallTimeout as exc:
            # A sanitizer that hangs is a broken plug-in: fail closed.
            raise OutputDenied(f"sanitizer timed out: {exc}") from exc
        except Exception as exc:
            # A sanitizer that raises is a broken plug-in: fail closed.
            raise OutputDenied(f"sanitizer failed: {exc}") from exc
        if not isinstance(result, SanitizerResult):
            raise OutputDenied("sanitizer returned garbage")
        if result.action == REJECT:
            raise OutputDenied(f"sanitizer rejected the message: {result.reason}")
        if result.action == ACCEPT:
            return message
        if result.action == TRIM:
            trimmed = result.message
            if not isinstance(trimmed, dict):
                raise OutputDenied("sanitizer trim must be an object")
            if not _is_trim_of(trimmed, message):
                raise OutputDenied("sanitizer may only trim, not add or rewrite")
            # A trim must still satisfy the schema.
            try:
                self.schema.validate(trimmed)
            except SchemaError as exc:
                raise OutputDenied(f"sanitizer trim broke the schema: {exc}") from exc
            return trimmed
        raise OutputDenied(f"sanitizer returned an unknown action: {result.action!r}")

    def _check_rate(self, account: RunAccounting) -> None:
        now = self._clock()
        if account.window_messages == 0 or (
                now - account.window_started) >= self.rate_window_seconds:
            account.window_started = now
            account.window_messages = 0
        if account.window_messages >= self.rate_max_messages:
            raise OutputDenied("run exceeds the message rate cap")
        account.window_messages += 1
