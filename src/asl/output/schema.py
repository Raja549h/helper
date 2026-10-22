"""A small JSON-Schema subset for typed output messages.

Only the keywords ASL actually needs are supported; anything else in a schema is
refused rather than ignored, so a typo in a schema can never silently widen
what the agent may say.

Supported keywords
------------------
``type``              object | array | string | integer | number | boolean | null
``properties``        map of property name -> subschema
``required``          list of property names that must be present
``additionalProperties``  must be ``false`` (extra properties are denied)
``items``             subschema for every array element
``minItems`` / ``maxItems``
``minLength`` / ``maxLength``
``pattern``           a regular expression the whole string must match
``enum``              the value must be one of these
``const``             the value must equal this
``minimum`` / ``maximum``
``freeText``          list of property names whose value is *free text*: it
                      gets a character allowlist and a length cap on top of
                      the schema's own rules

Standard library only.
"""

from __future__ import annotations

import re
from typing import Any

#: The default character allowlist for a free-text field: printable ASCII.
#: Anything outside it (a homoglyph, an emoji, a zero-width character) is
#: denied, because a glyph that looks like another one is a carrier.
DEFAULT_FREE_TEXT_CHARS = frozenset(chr(c) for c in range(0x20, 0x7F))

#: The default maximum length of a free-text field.
DEFAULT_FREE_TEXT_MAX = 512

#: The keywords this implementation understands.
KNOWN_KEYWORDS = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
        "pattern",
        "enum",
        "const",
        "minimum",
        "maximum",
        "freeText",
        "description",
        "title",
    }
)

#: The types this implementation understands.
KNOWN_TYPES = frozenset(
    {
        "object",
        "array",
        "string",
        "integer",
        "number",
        "boolean",
        "null",
    }
)


class SchemaError(ValueError):
    """The schema itself is wrong, or the message does not match it."""


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def check_schema(schema: Any) -> None:
    """Raise :class:`SchemaError` if the schema uses anything unsupported."""
    if not isinstance(schema, dict):
        raise SchemaError("a schema must be an object")
    unknown = set(schema) - KNOWN_KEYWORDS
    if unknown:
        raise SchemaError(f"unsupported schema keywords: {sorted(unknown)}")
    if "type" in schema:
        expected = schema["type"]
        types = expected if isinstance(expected, list) else [expected]
        for name in types:
            if name not in KNOWN_TYPES:
                raise SchemaError(f"unsupported type: {name!r}")
    if schema.get("additionalProperties", False) is not False:
        raise SchemaError("additionalProperties must be false: extra properties are denied")
    if "freeText" in schema:
        for name in schema["freeText"]:
            if not isinstance(name, str) or not name:
                raise SchemaError("freeText entries must be property names")
    for _name, sub in (schema.get("properties") or {}).items():
        check_schema(sub)
    if "items" in schema:
        check_schema(schema["items"])


class Schema:
    """A validated output schema."""

    def __init__(self, schema: dict):
        check_schema(schema)
        self.raw = schema
        self._free_text = frozenset(schema.get("freeText") or ())
        self._patterns: dict[str, re.Pattern[str]] = {}
        for name, sub in (schema.get("properties") or {}).items():
            pattern = sub.get("pattern")
            if pattern is not None:
                try:
                    self._patterns[name] = re.compile(pattern)
                except re.error as exc:
                    raise SchemaError(f"bad pattern for {name!r}: {exc}") from exc

    @property
    def free_text_fields(self) -> frozenset:
        return self._free_text

    def validate(self, message: Any) -> None:
        """Raise :class:`SchemaError` unless ``message`` matches the schema."""
        self._validate(message, self.raw, path="$")

    def _validate(self, value: Any, schema: dict, path: str) -> None:
        if "const" in schema and value != schema["const"]:
            raise SchemaError(f"{path}: value does not match the required constant")
        if "enum" in schema and value not in schema["enum"]:
            raise SchemaError(f"{path}: value is not one of the allowed values")
        if "type" in schema:
            expected = schema["type"]
            types = expected if isinstance(expected, list) else [expected]
            if not any(_type_ok(value, name) for name in types):
                raise SchemaError(f"{path}: expected {'/'.join(types)}, got {type(value).__name__}")
        if isinstance(value, dict):
            self._validate_object(value, schema, path)
        elif isinstance(value, list):
            self._validate_array(value, schema, path)
        elif isinstance(value, str):
            self._validate_string(value, schema, path)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            self._validate_number(value, schema, path)

    def _validate_object(self, value: dict, schema: dict, path: str) -> None:
        properties = schema.get("properties") or {}
        required = schema.get("required") or []
        for name in required:
            if name not in value:
                raise SchemaError(f"{path}: missing required property {name!r}")
        for name, item in value.items():
            if name not in properties:
                # additionalProperties is false: an undeclared property is denied.
                raise SchemaError(f"{path}: undeclared property {name!r}")
            self._validate(item, properties[name], f"{path}.{name}")

    def _validate_array(self, value: list, schema: dict, path: str) -> None:
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise SchemaError(f"{path}: too few items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise SchemaError(f"{path}: too many items")
        item_schema = schema.get("items")
        if item_schema is not None:
            for index, item in enumerate(value):
                self._validate(item, item_schema, f"{path}[{index}]")

    def _validate_string(self, value: str, schema: dict, path: str) -> None:
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise SchemaError(f"{path}: string is too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise SchemaError(f"{path}: string is too long")
        pattern = schema.get("pattern")
        if pattern is not None:
            try:
                compiled = self._patterns.get(path.split(".")[-1])
            except Exception:
                compiled = None
            if compiled is None:
                compiled = re.compile(pattern)
            if not compiled.search(value):
                raise SchemaError(f"{path}: string does not match the required pattern")

    def _validate_number(self, value: float, schema: dict, path: str) -> None:
        if "minimum" in schema and value < schema["minimum"]:
            raise SchemaError(f"{path}: number is below the minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise SchemaError(f"{path}: number is above the maximum")


def check_free_text(
    value: str,
    *,
    allowed: frozenset | None = None,
    max_length: int = DEFAULT_FREE_TEXT_MAX,
    path: str = "$",
) -> None:
    """Apply the free-text rules: a length cap and a character allowlist."""
    if not isinstance(value, str):
        raise SchemaError(f"{path}: expected a string")
    if len(value) > max_length:
        raise SchemaError(f"{path}: free text is too long")
    allow = DEFAULT_FREE_TEXT_CHARS if allowed is None else allowed
    for ch in value:
        if ch not in allow:
            raise SchemaError(f"{path}: character U+{ord(ch):04X} is not in the allowed set")
