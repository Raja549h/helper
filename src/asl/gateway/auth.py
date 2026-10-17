import hmac
import hashlib
import time
from typing import Optional

# Nonce cache to prevent replay (in production, use a Redis or memory cache with TTL)
_nonce_cache = set()

def authenticate_channel(payload: bytes, signature: str, timestamp: float, nonce: str, secret: str) -> bool:
    """
    Validates a strict channel request using HMAC-SHA256, timestamp, and nonce.
    Domain A must know the secret to talk to Domain B.
    """
    # 1. Clock skew (max 5 seconds)
    if abs(time.time() - timestamp) > 5.0:
        return False
        
    # 2. Replay protection
    if nonce in _nonce_cache:
        return False
    _nonce_cache.add(nonce)
    
    # 3. HMAC Validation
    msg = f"{timestamp}:{nonce}:".encode('utf-8') + payload
    expected = hmac.new(secret.encode('utf-8'), msg, hashlib.sha256).hexdigest()
    
    return hmac.compare_digest(expected, signature)
