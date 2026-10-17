"""Canonical JSON encoding and hashing for the trusted core.

Standard library only. Every primitive in :mod:`asl.core` hashes the same way,
so a byte written by one process verifies in another: objects are serialised
with sorted keys and no insignificant whitespace, and anything that could make
the encoding ambiguous or non-deterministic is refused instead of guessed at.

Fails closed: a value that cannot be canonicalised raises
:class:`CanonicalizationError`; callers must treat that as "deny".
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

# 64 KiB is far larger than any argument set a single authorised action needs,
# and small enough that hashing stays cheap. Anything bigger is refused.
MAX_CANONICAL_BYTES = 64 * 1024

# A value deeper than this is refused: nothing legitimate nests this far, and it
# keeps a hostile input from blowing the interpreter stack during validation.
MAX_DEPTH = 64


class CanonicalizationError(ValueError):
    """The value cannot be turned into a deterministic canonical form."""


def _check(value: Any, _depth: int = 0) -> None:
    """Reject anything that would make canonical JSON ambiguous or unsafe.

    Refused: NaN/Infinity, non-string object keys, unsupported types, strings
    that are not valid UTF-8 (lone surrogates), and excessive nesting.
    """
    if _depth > MAX_DEPTH:
        raise CanonicalizationError("value nests too deeply")
    if value is None or value is True or value is False:
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:  # lone surrogates are not canonicalisable
            raise CanonicalizationError("string is not valid UTF-8") from exc
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise CanonicalizationError("NaN and Infinity are not allowed")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError("object keys must be strings")
            _check(item, _depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check(item, _depth + 1)
        return
    raise CanonicalizationError(f"unsupported type: {type(value).__name__}")


def canonical_json(value: Any, *, max_bytes: int = MAX_CANONICAL_BYTES) -> str:
    """Return the canonical JSON text for ``value``.

    Deterministic across processes: keys sorted, separators fixed, non-ASCII
    characters preserved (still deterministic) rather than escaped.
    """
    _check(value)
    text = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    if len(text.encode("utf-8")) > max_bytes:
        raise CanonicalizationError("canonical form exceeds the size limit")
    return text


def canonical_bytes(value: Any, *, max_bytes: int = MAX_CANONICAL_BYTES) -> bytes:
    """UTF-8 bytes of :func:`canonical_json`."""
    return canonical_json(value, max_bytes=max_bytes).encode("utf-8")


def canonical_hash(value: Any, *, max_bytes: int = MAX_CANONICAL_BYTES) -> str:
    """SHA-256 hex digest of the canonical form — used for argument binding."""
    return hashlib.sha256(canonical_bytes(value, max_bytes=max_bytes)).hexdigest()


def _no_duplicate_keys(pairs):
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise CanonicalizationError(f"duplicate key: {key!r}")
        seen[key] = value
    return seen


def _reject_constant(name: str):
    raise CanonicalizationError(f"constant {name} is not allowed")


def parse_json_strict(text: str, *, max_bytes: int = MAX_CANONICAL_BYTES) -> Any:
    """Parse JSON text, refusing duplicate keys, NaN/Infinity and oversized input.

    Used wherever JSON arrives from outside the core, so that two different
    byte strings can never parse to the same value (a classic signature-bypass).
    """
    if not isinstance(text, str):
        raise CanonicalizationError("expected a JSON string")
    if len(text.encode("utf-8")) > max_bytes:
        raise CanonicalizationError("input exceeds the size limit")
    try:
        value = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except CanonicalizationError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise CanonicalizationError(f"invalid JSON: {exc}") from exc
    _check(value)
    return value
