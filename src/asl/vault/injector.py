"""Substitute ``{{secret:KEY}}`` placeholders, one policy-checked key at a time.

Two rules shape this file:

* **The policy is asked before the vault is opened for the caller's benefit.**
  ``grants(tool_name, key_name)`` comes from :class:`asl.policy.engine.PolicyEngine`
  (or nothing at all, which means deny). Expansion is not a convenience the vault
  grants itself: an allowed tool spending any credential in the vault is the
  lateral-movement step the vault exists to stop.
* **A failure says nothing.** Every refusal -- name not in the vault, name in the
  vault but not granted, no tool named, no policy loaded -- raises the same
  :class:`SecretResolutionError` with the same text, and the vault lookup happens
  in all of them, so neither the message nor the response time tells the caller
  whether the key exists. That is what makes probing to enumerate a vault useless.
"""

import logging
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from asl.vault.store import VaultManager

logger = logging.getLogger(__name__)

#: The only text a caller ever sees when a secret could not be spent. Named for
#: what it is -- a refusal message, not a credential -- so the scanner's
#: hardcoded-password heuristic does not fire on it and no `# nosec` is needed.
RESOLUTION_REFUSAL_TEXT = "Secret access denied or not found"

#: Argument trees are attacker-shaped; the same bound the sanitizer uses, so a
#: 100k-deep list fails with a message instead of a ``RecursionError``.
MAX_DEPTH = 128


class SecretResolutionError(ValueError):
    """A placeholder could not be filled. The reason is deliberately not carried."""

    def __init__(self, _message: str = RESOLUTION_REFUSAL_TEXT):
        super().__init__(RESOLUTION_REFUSAL_TEXT)


class SecretInjectionLimitError(ValueError):
    """The argument tree was deeper than ``MAX_DEPTH``; nothing was expanded."""


def contains_secret_reference(value: Any, _depth: int = 0) -> bool:
    """Whether this argument tree asks for a vault secret anywhere in it.

    The gateway needs the question when there is *no* vault at all: nothing can be
    expanded, so a call that names a secret cannot be honoured and must not run
    with the literal ``{{secret:KEY}}`` in it. Over-depth fails closed -- a tree
    too deep to inspect is a tree that cannot be cleared.
    """
    if _depth > MAX_DEPTH:
        return True
    if isinstance(value, str):
        return SecretInjector.PATTERN.search(value) is not None
    if isinstance(value, Mapping):
        return any(contains_secret_reference(item, _depth + 1) for item in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(contains_secret_reference(item, _depth + 1) for item in value)
    return False


class SecretInjector:
    """
    Scans tool arguments for placeholders like {{secret:api_key}}
    and replaces them with real vault values.
    """

    PATTERN = re.compile(r"\{\{secret:([^{}]+)\}\}")

    def __init__(
        self,
        vault: VaultManager,
        grants: Callable[[str, str], bool] | None = None,
    ):
        self.vault = vault
        self._grants = grants

    def resolve(self, key: str, tool_name: str | None) -> str:
        """The value behind one key name, if this tool may spend it.

        The lookup runs even when the grant will refuse, so a denial costs the
        same as a miss. The granted result is what is returned -- an ungranted
        value is dropped, never logged.
        """
        allowed = bool(self._grants(tool_name, key)) if (self._grants and tool_name) else False
        value = self.vault.get_secret(key)

        if not allowed or value is None:
            # Named in the log, which the agent never reads; the caller gets the
            # uniform error. A denied probe is a signal worth keeping for the
            # operator, the secret value is not.
            logger.warning(
                "secret resolution refused (tool=%s, key=%s, present=%s)",
                tool_name,
                key,
                value is not None,
            )
            raise SecretResolutionError()
        return value

    def _inject_string(self, text: str, tool_name: str | None) -> str:
        def repl(match):
            return self.resolve(match.group(1), tool_name)

        return self.PATTERN.sub(repl, text)

    def _inject_value(self, value: Any, tool_name: str | None, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise SecretInjectionLimitError(
                f"secret injection stopped at depth {MAX_DEPTH}; nothing was expanded"
            )
        if isinstance(value, str):
            return self._inject_string(value, tool_name)
        if isinstance(value, Mapping):
            return {k: self._inject_value(v, tool_name, depth + 1) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._inject_value(item, tool_name, depth + 1) for item in value]
        return value

    def inject_arguments(self, args: Mapping[str, Any], tool_name: str | None = None) -> dict[str, Any]:
        """Recursively injects secrets into arguments.

        Accepts any mapping or sequence, including the frozen (``MappingProxyType``)
        trees the gateway hands to execution, and always returns plain containers.
        ``tool_name`` is what the grant is matched against; without it nothing can
        be granted, so the placeholders stay unfilled and the call fails closed.
        """
        result = {}
        for k, v in args.items():
            result[k] = self._inject_value(v, tool_name, 1)
        return result
