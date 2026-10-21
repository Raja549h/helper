"""Algorithm registry for the trusted core.

Only algorithms that are explicitly registered *and enabled* may be used to sign
or verify tokens and audit entries. An unknown algorithm, or a known but
disabled algorithm, is denied. A version that is not the current one is denied.

This is the single place a new algorithm (for example a future post-quantum or
Ed25519 choice) would be added. Until then the registry contains exactly one
entry: HMAC-SHA256, enabled.

Standard library only. Part of the trusted core.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Optional


class AlgorithmError(Exception):
    """The requested algorithm or version is not acceptable. Fail closed."""


@dataclass(frozen=True)
class Algorithm:
    """One registered signing / verification algorithm."""

    id: str
    """Stable identifier written into tokens and audit entries (e.g. ``HS256``)."""

    name: str
    """Human-readable name (e.g. ``HMAC-SHA256``)."""

    enabled: bool = False
    """Only enabled algorithms may be used. A disabled algorithm is denied."""


class AlgorithmRegistry:
    """Holds the set of algorithms the core is allowed to use.

    The registry is intentionally small and static: algorithms are registered at
    import time, never discovered from the network or from configuration files
    an agent can influence.
    """

    def __init__(self) -> None:
        self._algorithms: Dict[str, Algorithm] = {}
        # The only algorithm shipped by this phase: HMAC-SHA256, enabled.
        self.register("HS256", "HMAC-SHA256", enabled=True)

    def register(
        self,
        algorithm_id: str,
        name: str,
        *,
        enabled: bool = False,
    ) -> None:
        """Register an algorithm. Callers must opt in to ``enabled=True``."""
        self._algorithms[algorithm_id] = Algorithm(algorithm_id, name, enabled)

    def enabled(self, algorithm_id: str) -> bool:
        """True only when the algorithm is known *and* enabled."""
        algorithm = self._algorithms.get(algorithm_id)
        return algorithm is not None and algorithm.enabled

    def require(self, algorithm_id: str) -> Algorithm:
        """Return the algorithm if it is known and enabled, else raise."""
        algorithm = self._algorithms.get(algorithm_id)
        if algorithm is None:
            raise AlgorithmError(f"unknown algorithm: {algorithm_id!r}")
        if not algorithm.enabled:
            raise AlgorithmError(f"algorithm disabled: {algorithm_id!r}")
        return algorithm

    def ids(self) -> FrozenSet[str]:
        """Every registered algorithm id, enabled or not."""
        return frozenset(self._algorithms)


#: The process-wide registry. HMAC-SHA256 is the only enabled algorithm.
DEFAULT_REGISTRY = AlgorithmRegistry()


#: The token / audit / checkpoint format version this core understands.
#: Any other version is denied on verify and never minted.
FORMAT_VERSION = 1


#: The algorithm id minted into every token and audit entry produced here.
DEFAULT_ALGORITHM_ID = "HS256"


def key_id(key: bytes) -> str:
    """A stable, non-secret identifier for a signing key.

    Used so verification can try several active key ids while minting always
    uses the current one. It is derived from the key material but never reveals
    it.
    """
    import hashlib

    return hashlib.sha256(key).hexdigest()[:16]
