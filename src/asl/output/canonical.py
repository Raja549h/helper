"""Canonicalisation of agent-to-outside messages.

The point of canonicalisation here is to remove every degree of freedom an
agent could use to smuggle a covert channel into an otherwise well-formed
message. After canonicalisation two messages that *mean* the same thing have
the same bytes, so a receiver cannot tell which of them the agent sent.

The rules:

* Unicode is normalised to NFC.
* Control characters (C0/C1, DEL), zero-width characters and bidi controls are
  **rejected**, not stripped: a message that contains one is denied, because a
  stripped character is still a signal.
* Numbers use a fixed format (six decimal places for floats), so a difference
  in the last bit of a float cannot carry information.
* Object keys are sorted.
* Whitespace inside strings is normalised (runs collapse to one space, ends
  are stripped), so trailing and leading spaces cannot carry a bit.
* Strings are emitted with non-ASCII preserved and JSON escaping.

Standard library only.
"""

from __future__ import annotations

import json
import math
import unicodedata
from typing import Any

#: The fixed number of decimal places a float is rendered with.
FLOAT_DECIMALS = 6

#: Zero-width characters: invisible, and therefore a perfect bit carrier.
ZERO_WIDTH = frozenset(
    {
        0x200B,
        0x200C,
        0x200D,
        0x2060,
        0xFEFF,
        0x180E,
    }
)

#: Bidirectional controls: they change how text *looks*, not what it means.
BIDI_CONTROLS = frozenset(
    {
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)

#: Whitespace that is normalised away (collapsed, then trimmed).
_WHITESPACE = " \t\n\r\v\f"


class OutputCanonicalizationError(ValueError):
    """The message contains something that must not cross the boundary."""


def _is_control(ch: str) -> bool:
    code = ord(ch)
    if code == 0x7F:
        return True
    if code < 0x20:
        # Tab, newline and carriage return are whitespace, not rejected.
        return ch not in "\t\n\r"
    if 0x80 <= code <= 0x9F:
        return True
    return False


def check_string(text: str) -> None:
    """Raise if ``text`` contains a control, zero-width or bidi character."""
    for ch in text:
        code = ord(ch)
        if code in ZERO_WIDTH:
            raise OutputCanonicalizationError(f"zero-width character U+{code:04X} is not allowed")
        if code in BIDI_CONTROLS:
            raise OutputCanonicalizationError(f"bidi control U+{code:04X} is not allowed")
        if _is_control(ch):
            raise OutputCanonicalizationError(f"control character U+{code:04X} is not allowed")


def normalize_text(text: str) -> str:
    """NFC-normalise, reject hidden characters, and normalise whitespace."""
    if not isinstance(text, str):
        raise OutputCanonicalizationError("expected a string")
    check_string(text)
    normalized = unicodedata.normalize("NFC", text)
    # Collapse runs of whitespace to a single space and trim the ends.
    out = []
    pending_space = False
    for ch in normalized:
        if ch in _WHITESPACE:
            pending_space = True
            continue
        if pending_space:
            out.append(" ")
            pending_space = False
        out.append(ch)
    return "".join(out).strip()


def format_number(value: Any) -> str:
    """Render a number with a fixed format.

    Integers are exact. Floats get a fixed number of decimal places, so two
    floats that differ only in the last bits render identically and cannot
    carry a bit.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise OutputCanonicalizationError("NaN and Infinity are not allowed")
        if value == 0.0:
            value = 0.0  # collapse -0.0
        return f"{value:.{FLOAT_DECIMALS}f}"
    raise OutputCanonicalizationError(f"not a number: {type(value).__name__}")


def canonical_output(value: Any) -> str:
    """Render a message as its canonical text.

    The result is deterministic: equal messages produce equal text, and every
    covert degree of freedom (key order, whitespace, float precision, hidden
    characters) has been removed.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return format_number(value)
    if isinstance(value, str):
        return json.dumps(normalize_text(value), ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical_output(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value):
            if not isinstance(key, str):
                raise OutputCanonicalizationError("object keys must be strings")
            check_string(key)
            parts.append(json.dumps(key, ensure_ascii=False) + ":" + canonical_output(value[key]))
        return "{" + ",".join(parts) + "}"
    raise OutputCanonicalizationError(f"unsupported type: {type(value).__name__}")
