"""The trusted core: canonicalisation, algorithms, tokens, audit, kill, lifecycle.

The modules are the public API (``from asl.core.tokens import TokenAuthority``).
This package root used to re-export every name eagerly: 208 lines of the
3,000-line trusted-computing-base budget for an import wall nothing in the tree
actually used. Resolution is lazy now (PEP 562), so ``from asl.core import
TokenAuthority`` keeps working without importing the whole core at package
import time, and the freed lines carry the asymmetric token dispatch instead.
"""

from __future__ import annotations

import importlib
from typing import Any

#: Every module whose public names the package root exposes. Order only matters
#: for shadowed names, and there are none today.
_MODULES = (
    "algorithm",
    "canonical",
    "tokens",
    "audit",
    "kill",
    "killstate",
    "lifecycle",
    "run_manifest",
    "signals",
    "heartbeat",
)


def __getattr__(name: str) -> Any:
    """Resolve one core name from the module that defines it. Never guess."""
    if name.startswith("_"):
        raise AttributeError(name)
    for module_name in _MODULES:
        module = importlib.import_module(f"asl.core.{module_name}")
        if hasattr(module, name):
            return getattr(module, name)
    raise AttributeError(f"module 'asl.core' has no attribute {name!r}")


def __dir__() -> list[str]:
    names: set[str] = set()
    for module_name in _MODULES:
        module = importlib.import_module(f"asl.core.{module_name}")
        names.update(n for n in dir(module) if not n.startswith("_"))
    return sorted(names)
