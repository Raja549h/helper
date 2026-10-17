from typing import Set

class OutputInspector:
    """
    Redacts known secrets from any text before it is returned to the agent or logged.
    """
    def __init__(self):
        # We store the active plaintext secrets in memory during a session.
        # This is safe because memory is cleared on process exit.
        self._active_secrets: Set[str] = set()

    def register_secret(self, secret: str):
        """Registers a secret that must be redacted from future outputs."""
        if secret and len(secret) > 3: # Don't redact tiny strings like 'yes'
            self._active_secrets.add(secret)

    def clear(self):
        self._active_secrets.clear()

    def redact(self, text: str) -> str:
        """Replaces exact matches of registered secrets with [REDACTED]."""
        if not text or not isinstance(text, str):
            return str(text)
            
        redacted = text
        for secret in self._active_secrets:
            if secret in redacted:
                redacted = redacted.replace(secret, "[REDACTED]")
        return redacted
