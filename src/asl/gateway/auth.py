"""Channel authentication using HMAC-SHA256, timestamps and nonces.

Hardened (Group 1, item 1.9):
* math.isfinite(ts) is checked before any use of the timestamp.
* UnicodeEncodeError / non-ASCII signatures return False (401) before
  compare_digest is ever called.
* HMAC is verified BEFORE the nonce is stored, so a bad signature can never
  pollute the replay cache.
* The nonce cache is a bounded OrderedDict LRU/TTL (max 100,000 entries);
  old entries are evicted on insert when full.
* The signed timestamp is serialized unambiguously (repr(float)) so an
  attacker cannot truncate or pad it to create a forgery.
"""

import hashlib
import hmac
import math
import time
from collections import OrderedDict

#: Maximum number of nonces retained in the replay cache.
NONCE_MAX = 100_000
#: Nonce TTL in seconds (matches the 5-second clock-skew window).
NONCE_TTL = 5.0

# Nonce cache to prevent replay. Bounded OrderedDict LRU/TTL.
_nonce_cache: "OrderedDict[str, float]" = OrderedDict()


def _evict_expired(now: float) -> None:
    """Remove entries older than NONCE_TTL from the cache."""
    cutoff = now - NONCE_TTL
    while _nonce_cache and next(iter(_nonce_cache.values())) < cutoff:
        _nonce_cache.popitem(last=False)


def _evict_if_full() -> None:
    """Evict the oldest entry if the cache is at capacity."""
    if len(_nonce_cache) >= NONCE_MAX:
        _nonce_cache.popitem(last=False)


def authenticate_channel(
    payload: bytes, signature: str, timestamp: float, nonce: str, secret: str
) -> bool:
    """
    Validates a strict channel request using HMAC-SHA256, timestamp, and nonce.
    Domain A must know the secret to talk to Domain B.

    Returns True only when every check passes, in this order:
    1. Timestamp is finite.
    2. Clock skew is within 5 seconds.
    3. HMAC signature verifies (constant-time).
    4. Nonce is not a replay (and is then stored).
    Any failure returns False -- never raises, never leaks details.
    """
    # 1. Timestamp must be finite (reject NaN / Inf before they reach math).
    if not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp):
        return False

    # 2. Clock skew (max 5 seconds).
    now = time.time()
    if abs(now - timestamp) > 5.0:
        return False

    # 3. HMAC validation. The signature must be pure ASCII; non-ASCII
    #    signatures are rejected before compare_digest to avoid
    #    UnicodeEncodeError leaking through.
    try:
        sig_bytes = signature.encode("ascii")
    except UnicodeEncodeError:
        return False

    # Serialize the timestamp unambiguously: repr(float) gives the shortest
    # string that round-trips to the same double, so truncation/padding
    # cannot produce a valid forgery.
    msg = f"{timestamp!r}:{nonce}:".encode("utf-8") + payload
    try:
        secret_bytes = secret.encode("utf-8")
    except UnicodeEncodeError:
        return False

    expected = hmac.new(secret_bytes, msg, hashlib.sha256).hexdigest().encode("ascii")
    if not hmac.compare_digest(sig_bytes, expected):
        return False

    # 4. Replay protection -- only reached after HMAC verification.
    _evict_expired(now)
    if nonce in _nonce_cache:
        return False
    _evict_if_full()
    _nonce_cache[nonce] = now
    return True
