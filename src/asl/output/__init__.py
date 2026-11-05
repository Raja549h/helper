"""The output channel: the one door every agent-to-outside message goes through.

Modules
-------
``canonical``  canonicalisation (Unicode, numbers, keys, whitespace)
``schema``     a small JSON-Schema subset for typed messages
``channel``    the channel itself: schema, canonicalisation, caps, sanitizers
``leak``       measuring how many covert bits a message still carries
``gate``       the runtime check on a served result: a quota and a measurement
"""

from asl.output.canonical import (
    OutputCanonicalizationError,
    canonical_output,
    check_string,
    normalize_text,
)
from asl.output.channel import (
    ACCEPT,
    REJECT,
    TRIM,
    OutputChannel,
    OutputDenied,
    OutputResult,
    Sanitizer,
    SanitizerResult,
)
from asl.output.gate import (
    DEFAULT_STRICT_QUOTA_BYTES,
    OutputGateVerdict,
    check_output,
    strict_output_enabled,
)
from asl.output.leak import (
    CovertChannel,
    LeakReport,
    error_count,
    measure_all,
    measure_channel,
    total_bits_per_second,
)
from asl.output.schema import Schema, SchemaError, check_free_text, check_schema

__all__ = [
    "OutputCanonicalizationError",
    "canonical_output",
    "check_string",
    "normalize_text",
    "OutputChannel",
    "OutputDenied",
    "OutputResult",
    "Sanitizer",
    "SanitizerResult",
    "ACCEPT",
    "TRIM",
    "REJECT",
    "CovertChannel",
    "LeakReport",
    "measure_all",
    "measure_channel",
    "total_bits_per_second",
    "error_count",
    "Schema",
    "SchemaError",
    "check_free_text",
    "check_schema",
    "OutputGateVerdict",
    "check_output",
    "strict_output_enabled",
    "DEFAULT_STRICT_QUOTA_BYTES",
]
