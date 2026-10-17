import re
from typing import Any, Dict

from asl.vault.store import VaultManager

class SecretInjector:
    """
    Scans tool arguments for placeholders like {{secret:api_key}} 
    and replaces them with real vault values.
    """
    PATTERN = re.compile(r'\{\{secret:([^}]+)\}\}')
    
    def __init__(self, vault: VaultManager):
        self.vault = vault

    def _inject_string(self, text: str) -> str:
        if not isinstance(text, str):
            return text
            
        def repl(match):
            key = match.group(1)
            val = self.vault.get_secret(key)
            if val is None:
                raise ValueError(f"Secret '{key}' not found in vault")
            return val
            
        return self.PATTERN.sub(repl, text)

    def inject_arguments(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Recursively injects secrets into arguments."""
        result = {}
        for k, v in args.items():
            if isinstance(v, str):
                result[k] = self._inject_string(v)
            elif isinstance(v, dict):
                result[k] = self.inject_arguments(v)
            elif isinstance(v, list):
                result[k] = [self._inject_string(i) if isinstance(i, str) else i for i in v]
            else:
                result[k] = v
        return result
