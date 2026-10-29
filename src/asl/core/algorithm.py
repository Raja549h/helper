"""Algorithm registry for the trusted core.

Only algorithms that are explicitly registered *and enabled* may be used to sign
or verify tokens and audit entries. An unknown algorithm, or a known but
disabled algorithm, is denied. A version that is not the current one is denied.

This is the single place a new algorithm is added. Two ids are registered:
HMAC-SHA256 (the legacy shared-secret form the audit chain and old evidence
use) and ML-DSA-87 (FIPS 204, the asymmetric form a :class:`TokenAuthority`
uses when an ML-DSA-87 scheme is injected). Registering an id only says the
core knows its wire shape; whether a token can actually be signed or verified
still depends on a key or scheme being present, and a process without the
provider refuses rather than falling back to a shared secret.

Standard library only. Part of the trusted core.
"""

from __future__ import annotations

from dataclasses import dataclass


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
        self._algorithms: dict[str, Algorithm] = {}
        # Legacy shared-secret form: the audit chain and existing evidence.
        self.register(DEFAULT_ALGORITHM_ID, "HMAC-SHA256", enabled=True)
        # Asymmetric form: usable only when an ML-DSA-87 scheme is injected.
        self.register(PQC_ALGORITHM_ID, "ML-DSA-87 (FIPS 204)", enabled=True)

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

    def ids(self) -> frozenset[str]:
        """Every registered algorithm id, enabled or not."""
        return frozenset(self._algorithms)


#: The token / audit / checkpoint format version this core understands.
#: Any other version is denied on verify and never minted.
FORMAT_VERSION = 1


#: The legacy HMAC-SHA256 id: what the audit chain and a key-holding
#: authority name when no asymmetric scheme is injected.
DEFAULT_ALGORITHM_ID = "HS256"


#: The asymmetric id: NIST FIPS 204 ML-DSA-87 (Dilithium5).
PQC_ALGORITHM_ID = "ML-DSA-87"


#: FIPS 204 ML-DSA-87 signature bytes, and its unpadded base64url length.
#: A token or document carries exactly one of these forms; any other length
#: is malformed before a key is touched.
ML_DSA_87_SIGNATURE_BYTES = 4627
ML_DSA_87_SIGNATURE_CHARS = (ML_DSA_87_SIGNATURE_BYTES * 4 + 2) // 3


#: The exact signature wire length accepted per algorithm id.
SIGNATURE_WIRE_LENGTHS = {
    DEFAULT_ALGORITHM_ID: 64,
    PQC_ALGORITHM_ID: ML_DSA_87_SIGNATURE_CHARS,
}


#: The process-wide registry: both ids registered, both enabled.
DEFAULT_REGISTRY = AlgorithmRegistry()


def key_id(key: bytes) -> str:
    """A stable, non-secret identifier for a signing key.

    Used so verification can try several active key ids while minting always
    uses the current one. It is derived from the key material but never reveals
    it.
    """
    import hashlib

    return hashlib.sha256(key).hexdigest()[:16]
