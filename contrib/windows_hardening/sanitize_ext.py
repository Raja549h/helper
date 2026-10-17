"""Contrib: Windows path hardening.

The strict-rejection rules live in the Trusted Core (asl.policy.sanitize) because
the decision must not depend on an optional adapter being installed. This module
is kept for deployments that call it directly.
"""

from asl.policy.sanitize import WINDOWS_RESERVED_NAMES, SecuritySanitizer


def enforce_windows_strict_rejections(clean_path: str) -> None:
    """
    STRICT REJECTIONS: NTFS alternate data streams, trailing dots/spaces,
    device-prefix bypasses and reserved device names. Raises ValueError.
    """
    SecuritySanitizer.reject_ambiguous_path(clean_path)


__all__ = ["enforce_windows_strict_rejections", "WINDOWS_RESERVED_NAMES"]
