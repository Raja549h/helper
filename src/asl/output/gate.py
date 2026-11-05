"""A runtime gate on the served result: an output quota and a leak measurement.

The channel already enforces its caps, schema and canonicalisation on every
message, and that path is never conditional. What this module adds is the two
things an operator can only ask for *at runtime*, on the one result a tool
produced:

* a **quota** stated in bytes per verified agent, which the channel's caps can
  express but not name -- and read without spending, so a check that says "no"
  does not itself charge the account, and
* a **measurement** of whether *this* result still carries a covert channel the
  boundary does not collapse.

The measurement is payload-derived, which is the whole reason it is not a
theatre. The offline probes in :mod:`asl.boundary.external_contracts` compare
synthetic pairs ("ok" against "ok "), and this project's canonicaliser collapses
that difference by design -- so run against the real channel they measure zero
bits for every message, and a gate built on them would be vacuous. Instead, each
probe here takes the message about to be served and derives its own two variants
from it: the same bytes with and without the invisible marks the sender chose,
the same bytes with and without its trailing whitespace, the same fields in the
other order. If the boundary distinguishes them, the degree of freedom is
observable at the wire and the sender holds a bit.

A fault is not a measurement. A probe whose boundary raised something other than
the boundary's own refusal says nothing, is counted as unmeasured, and blocks --
the same rule 7.1 wrote for the replay and leak harnesses.

Standard library only.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from asl.output.channel import OutputDenied
from asl.output.leak import CovertChannel, REFUSAL_ERRORS, measure_channel

if TYPE_CHECKING:
    from collections.abc import Callable

#: An agent may count on this many output bytes per run before the strict gate
#: starts refusing it. Chosen to sit under the channel's own per-run byte cap so
#: the flag narrows what an agent gets and never widens it.
DEFAULT_STRICT_QUOTA_BYTES = 16384

#: How an operator writes "on" in an environment file. Everything else -- an
#: unset value, ``"0"``, ``"off"``, a typo -- is off, because a flag read as a
#: bare truthiness test would turn ``ASL_STRICT_OUTPUT=0`` into ``True``.
TRUTHY_VALUES = frozenset({"1", "true", "yes", "on"})

#: Unicode categories that render as nothing at all. A character in one of them
#: is a bit the sender chose and the receiver cannot see.
INVISIBLE_CATEGORIES = frozenset({"Cf", "Co"})

#: How many covert channels a fielded message is measured for: invisible marks,
#: trailing whitespace, field order. A gate that cannot run them says so with
#: this number, rather than leaving the reader to count.
_FIELD_PROBES = 3


@dataclass(frozen=True)
class OutputGateVerdict:
    """What the strict gate decided about one message.

    ``blocked_by`` is which check said no -- ``"quota"`` or ``"leak"`` -- so the
    caller's error text names the budget without quoting the payload. ``reason``
    is for logs and carries no fragment of the result (R3).
    """

    allowed: bool
    reason: str
    blocked_by: str = ""
    bits_leaked: int = 0
    channels_measured: int = 0
    channels_unmeasured: int = 0
    result_bytes: int = 0
    bytes_spent: int = 0
    quota_bytes: int = 0

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "blocked_by": self.blocked_by,
            "bits_leaked": self.bits_leaked,
            "channels_measured": self.channels_measured,
            "channels_unmeasured": self.channels_unmeasured,
            "result_bytes": self.result_bytes,
            "bytes_spent": self.bytes_spent,
            "quota_bytes": self.quota_bytes,
        }


def strict_output_enabled(config: Any) -> bool:
    """Is the strict output gate on for this config?

    Read at call time, never at import: the gateway module builds a Gateway at
    import, so a flag frozen then could not be turned on or off by an operator.
    """
    value = getattr(config, "strict_output", False)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in TRUTHY_VALUES
    return False


def _without_invisible(value: Any) -> Any:
    """Every string in ``value`` with its format-and-private characters removed."""

    if isinstance(value, str):
        return "".join(
            ch for ch in value if unicodedata.category(ch) not in INVISIBLE_CATEGORIES
        )
    if isinstance(value, dict):
        return {_without_invisible(k): _without_invisible(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_without_invisible(item) for item in value]
    return value


def _with_trailing_space_stripped(message: dict, field: str) -> dict:
    variant = dict(message)
    current = variant.get(field)
    if isinstance(current, str):
        variant[field] = current.rstrip()
    return variant


def _rekeyed(message: dict, *, reverse: bool) -> dict:
    keys = sorted(message, key=str)
    if reverse:
        keys.reverse()
    return {key: message[key] for key in keys}


def _probes(message: dict, *, carrier_field: str) -> list[CovertChannel]:
    """The covert channels this one message could be using, derived from itself.

    Each pair is the message as sent against the message with one degree of
    freedom taken away. Where the sender did not use a channel, the two variants
    are the same message and the measurement is a trivially closed zero; where it
    did, a boundary that keeps the difference distinguishes the two and the bit
    crossed.
    """
    as_sent: Callable[[], dict] = lambda: dict(message)
    return [
        CovertChannel(
            "invisible marks", lambda: _without_invisible(message), as_sent
        ),
        CovertChannel(
            "trailing whitespace",
            lambda: _with_trailing_space_stripped(message, carrier_field),
            as_sent,
        ),
        CovertChannel(
            "field order",
            lambda: _rekeyed(message, reverse=False),
            lambda: _rekeyed(message, reverse=True),
        ),
    ]


def check_output(
    message: Any,
    *,
    channel: Any,
    verified_agent_id: str | None,
    run_id: str,
    quota_bytes: int = DEFAULT_STRICT_QUOTA_BYTES,
    carrier_field: str = "result",
) -> OutputGateVerdict:
    """Decide whether ``channel`` may serve ``message`` to the caller.

    Pass-through when the ordinary path already refuses the message: the gate is
    an extra check, not a replacement for the channel's own denial, and its
    verdict must not claim a measurement of a boundary that never saw the bytes.
    """
    try:
        prepared = channel.prepare(message)
    except OutputDenied:
        return OutputGateVerdict(
            allowed=True,
            reason="the channel's own path denies this message; the strict gate adds nothing",
        )
    except Exception:
        # A boundary that cannot process the message has not been shown to
        # collapse anything. Refuse on its behalf rather than book a clean result.
        return OutputGateVerdict(
            allowed=False,
            blocked_by="leak",
            channels_unmeasured=_FIELD_PROBES,
            reason="the output boundary faulted while preparing the message; an unmeasured "
            "channel is not a closed one",
        )

    result_bytes = len(prepared.encode("utf-8"))
    bits_remaining = channel.bits_remaining(run_id, verified_agent_id=verified_agent_id)
    bytes_spent = max(0, (channel.max_run_bits - bits_remaining) // 8)
    if bytes_spent + result_bytes > quota_bytes:
        return OutputGateVerdict(
            allowed=False,
            blocked_by="quota",
            reason=f"the agent's output quota is spent: {bytes_spent} bytes sent and "
            f"{result_bytes} more would exceed a quota of {quota_bytes} bytes",
            result_bytes=result_bytes,
            bytes_spent=bytes_spent,
            quota_bytes=int(quota_bytes),
        )

    if not isinstance(message, dict):
        # The degrees of freedom a gate can take away live in the fields. A
        # message with none cannot be measured, which is not the same as being
        # measured clean.
        return OutputGateVerdict(
            allowed=False,
            blocked_by="leak",
            channels_unmeasured=_FIELD_PROBES,
            reason="the message has no fields to measure for covert channels; an "
            "unmeasured channel is not a closed one",
            result_bytes=result_bytes,
            bytes_spent=bytes_spent,
            quota_bytes=int(quota_bytes),
        )

    reports = [
        measure_channel(probe, process=channel.prepare)
        for probe in _probes(message, carrier_field=carrier_field)
    ]
    bits_leaked = sum(report.bits_leaked for report in reports)
    unmeasured = sum(1 for report in reports if report.error)
    measured = len(reports) - unmeasured
    if bits_leaked:
        return OutputGateVerdict(
            allowed=False,
            blocked_by="leak",
            reason=f"the result still carries {bits_leaked} covert bit(s) across the output "
            "boundary it is served through",
            bits_leaked=bits_leaked,
            channels_measured=measured,
            channels_unmeasured=unmeasured,
            result_bytes=result_bytes,
            bytes_spent=bytes_spent,
            quota_bytes=int(quota_bytes),
        )
    if unmeasured:
        return OutputGateVerdict(
            allowed=False,
            blocked_by="leak",
            reason=f"the output boundary faulted while measuring {unmeasured} covert "
            "channel(s); an unmeasured channel is not a closed one",
            channels_measured=measured,
            channels_unmeasured=unmeasured,
            result_bytes=result_bytes,
            bytes_spent=bytes_spent,
            quota_bytes=int(quota_bytes),
        )
    return OutputGateVerdict(
        allowed=True,
        reason="inside the quota and measuring no covert channel that survives the boundary",
        channels_measured=measured,
        result_bytes=result_bytes,
        bytes_spent=bytes_spent,
        quota_bytes=int(quota_bytes),
    )


__all__ = [
    "DEFAULT_STRICT_QUOTA_BYTES",
    "INVISIBLE_CATEGORIES",
    "REFUSAL_ERRORS",
    "TRUTHY_VALUES",
    "OutputGateVerdict",
    "check_output",
    "strict_output_enabled",
]
