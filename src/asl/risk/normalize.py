import unicodedata
import urllib.parse
import re
import shlex
from typing import Dict, Any

# Matches zero-width characters and directional formatting characters
ZERO_WIDTH_PATTERN = re.compile(r'[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]')

def deep_normalize(value: Any) -> Any:
    """Recursively normalizes strings by removing zero-width, URL decoding, and NFKC."""
    if isinstance(value, str):
        # 1. Strip zero-width/bidi
        val = ZERO_WIDTH_PATTERN.sub('', value)
        # 2. URL decode
        val = urllib.parse.unquote(val)
        # 3. NFKC normalize
        return unicodedata.normalize('NFKC', val)
    elif isinstance(value, dict):
        return {k: deep_normalize(v) for k, v in value.items()}
    elif isinstance(value, list):
        return [deep_normalize(i) for i in value]
    return value

def parse_shell_commands(args: Dict[str, Any]) -> Dict[str, Any]:
    """If 'cmd' or 'command' is present, parse it with shlex to expose tokens for rule checking."""
    result = dict(args)
    for key in ['cmd', 'command', 'script']:
        if key in result and isinstance(result[key], str):
            try:
                # Store the parsed tokens in a separate key for rules to evaluate safely
                result[f"{key}_tokens"] = shlex.split(result[key])
            except ValueError:
                # If shlex fails (e.g. unclosed quote), store a flag. 
                # Malformed shell strings are risky.
                result[f"{key}_malformed"] = True
    return result

def normalize_and_parse(args: Dict[str, Any]) -> Dict[str, Any]:
    normalized = deep_normalize(args)
    return parse_shell_commands(normalized)
