"""Redact registered secrets from output -- in every form a tool can echo them in.

The old version compared the registered plaintext as an exact substring. That is
the whole of the problem: an agent that runs ``echo $TOKEN | base64``, or a service
that reflects a key in a JSON body after percent-encoding, walks its copy straight
out of the gateway, into the tool result, and into the audit trail this class is
supposed to keep clean. So each registered secret is expanded into the encodings
an echo can plausibly take -- raw, hex (both cases), standard and URL-safe base64
(with and without padding), URL-encoded and ``quote_plus`` -- and every one of them
is redacted.

Two honest limits, both of which are better stated here than discovered later:

* A secret split across two outputs, or folded inside a larger base64 blob whose
  plaintext is not the secret alone, is not caught. Recovering those means
  decoding the world, and a decoder that wrong stops redacting altogether.
* Anything shorter than four characters is never registered, and a registered
  secret shorter than eight is only matched when it stands alone. ``abc123`` in
  ``token=abc123&x=1`` is a credential; the letters inside ``abc1234567`` are not.

The plaintexts live in this process for the lifetime of the session, which is what
makes redaction possible at all; they are never logged, and ``clear`` drops them.
"""

import base64
import logging
import re
from urllib.parse import quote, quote_plus

logger = logging.getLogger(__name__)

REPLACEMENT = "[REDACTED]"

#: Below this, a "secret" is an ordinary English word and redacting it destroys
#: the log. The floor predates this work and is deliberately kept.
MIN_SECRET_LENGTH = 4

#: Below this, a raw match has to stand alone -- short strings are pieces of
#: longer words all the time.
SHORT_SECRET_LENGTH = 8


def _variants(secret: str) -> set[str]:
    """Every encoding of ``secret`` that an echo or a reflected response can take."""
    raw = secret.encode("utf-8")
    found: set[str] = {secret}

    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        encoded = encode(raw).decode("ascii")
        found.add(encoded)
        found.add(encoded.rstrip("="))

    hexified = raw.hex()
    found.add(hexified)
    found.add(hexified.upper())

    found.add(quote(secret, safe=""))
    found.add(quote_plus(secret, safe=""))

    return {variant for variant in found if len(variant) >= MIN_SECRET_LENGTH}


class OutputInspector:
    """
    Redacts known secrets from any text before it is returned to the agent or logged.
    """

    def __init__(self):
        # We store the active plaintext secrets in memory during a session.
        # This is safe because memory is cleared on process exit.
        self._manual: set[str] = set()
        self._from_vault: set[str] = set()
        self._patterns: list[tuple[str, re.Pattern]] = []
        self._vault_generation: int | None = None

    def register_secret(self, secret: str):
        """Registers a secret that must be redacted from future outputs."""
        if secret and len(secret) >= MIN_SECRET_LENGTH:  # Don't redact tiny strings like 'yes'
            self._manual.add(secret)
            self._rebuild()

    def sync_with_vault(self, vault) -> bool:
        """Re-register from the vault when its contents changed.

        Cheap on the common path: one integer read. A rotation moves the
        generation but not the plaintexts, so the registry is rebuilt with the same
        values -- re-reading them is also how a rotated vault is caught before an
        injection writes an unredacted copy.

        A row that will not decrypt raises: silently registering *most* of the
        secrets is how one of them leaks.
        """
        generation = vault.generation()
        if self._vault_generation == generation:
            return False

        loaded: set[str] = set()
        for key_name in vault.list_secrets():
            value = vault.get_secret(key_name)
            if value:
                loaded.add(value)

        self._from_vault = loaded
        self._vault_generation = generation
        self._rebuild()
        logger.info("redaction registry refreshed from the vault (%d secrets)", len(loaded))
        return True

    def clear(self):
        self._manual.clear()
        self._from_vault.clear()
        self._vault_generation = None
        self._patterns = []

    @property
    def registered_count(self) -> int:
        """How many secrets are being watched. Names and values are not exposed."""
        return len(self._manual | self._from_vault)

    def _rebuild(self):
        literals: set[str] = set()
        for secret in self._manual | self._from_vault:
            literals |= _variants(secret)

        # Longest first: the padded base64 form is replaced as a whole instead of
        # leaving its "=" tail behind after the unpadded pattern has had its turn.
        ordered = sorted(literals, key=len, reverse=True)
        patterns = []
        for literal in ordered:
            anchor = (
                literal in self._manual | self._from_vault
                and len(literal) < SHORT_SECRET_LENGTH
            )
            if anchor:
                # A short secret only counts when it stands alone.
                pattern = rf"(?<![A-Za-z0-9_]){re.escape(literal)}(?![A-Za-z0-9_])"
            else:
                pattern = re.escape(literal)
            patterns.append((literal, re.compile(pattern)))
        self._patterns = patterns

    def redact(self, text: str) -> str:
        """Replaces every encoding of every registered secret with ``[REDACTED]``."""
        if not text or not isinstance(text, str):
            return str(text)

        redacted = text
        for _literal, pattern in self._patterns:
            redacted = pattern.sub(REPLACEMENT, redacted)
        return redacted
