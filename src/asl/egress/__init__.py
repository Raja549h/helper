"""Mediated egress: the sandbox's only network channel, and the services it may reach.

The sandbox has no route of its own. Requests go to the gateway over a local
mediated connection; the gateway resolves DNS itself, validates the final
destination address after every redirect, requires a single-use capability token
bound to the exact request, and connects to the address it validated.

* :mod:`asl.egress.ipguard` — decode and classify an address, in every encoding.
* :mod:`asl.egress.urlguard` — parse a URL and clear it against the allowlist.
* :mod:`asl.egress.allowlist` — the per-run destination set (default deny).
* :mod:`asl.egress.mediator` — the gateway side: verify, validate, fetch.
* :mod:`asl.egress.helpers` — caged helper services and the confused-deputy trap.
"""

from asl.egress.allowlist import AllowEntry, Allowlist, allowlist_from_config, normalize_host
from asl.egress.errors import (
    EgressDenied,
    EgressError,
    EgressTokenError,
    EgressTransportError,
)
from asl.egress.helpers import CagedHelper, PackageMirror
from asl.egress.ipguard import (
    BLOCKED_CATEGORIES,
    CLOUD_METADATA_IPS,
    STRUCTURAL_CATEGORIES,
    blocked_reason,
    categories,
    is_forbidden,
    parse_ip_literal,
    parse_ipv4_loose,
    validate_ip_text,
)
from asl.egress.mediator import (
    EGRESS_ACTION,
    EgressRequest,
    EgressResponse,
    MediatedEgress,
    coerce_request,
    pinned_http_fetch,
)
from asl.egress.urlguard import (
    ALLOWED_SCHEMES,
    PinnedTarget,
    Target,
    parse_target,
    resolve_with_getaddrinfo,
    validate_target,
)

__all__ = [
    # errors
    "EgressError",
    "EgressDenied",
    "EgressTokenError",
    "EgressTransportError",
    # ip guard
    "BLOCKED_CATEGORIES",
    "STRUCTURAL_CATEGORIES",
    "CLOUD_METADATA_IPS",
    "blocked_reason",
    "categories",
    "is_forbidden",
    "parse_ip_literal",
    "parse_ipv4_loose",
    "validate_ip_text",
    # allowlist
    "AllowEntry",
    "Allowlist",
    "normalize_host",
    "allowlist_from_config",
    # url guard
    "ALLOWED_SCHEMES",
    "Target",
    "PinnedTarget",
    "parse_target",
    "validate_target",
    "resolve_with_getaddrinfo",
    # mediator
    "EGRESS_ACTION",
    "EgressRequest",
    "EgressResponse",
    "MediatedEgress",
    "coerce_request",
    "pinned_http_fetch",
    # helpers
    "CagedHelper",
    "PackageMirror",
]
