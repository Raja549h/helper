"""The stateless run environment: a read-only, hash-verified golden workspace.

``workspace``  the golden image, the digest, and the run environment
"""

from asl.runenv.workspace import (
    EMPTY_DIGEST,
    GoldenImage,
    ImageMismatch,
    PolicyDenied,
    ResidualStateError,
    RunEnvironment,
    WorkspaceDestroyError,
    WorkspaceEscape,
    tree_digest,
)

__all__ = [
    "GoldenImage",
    "RunEnvironment",
    "ImageMismatch",
    "ResidualStateError",
    "PolicyDenied",
    "WorkspaceEscape",
    "WorkspaceDestroyError",
    "tree_digest",
    "EMPTY_DIGEST",
]
