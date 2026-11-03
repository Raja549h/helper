"""Step 0.4: no test may resolve the operator's own ASL state directory.

``tests/conftest.py`` already diffs the real directory before and after every
test, so a *write* to it fails. A read does not -- and since Group 3 made the
audit chain fail-closed, resolving the operator's directory is itself dangerous:
opening a chain that does not verify trips the kill switch and raises
``AuditIntegrityError`` from inside the test. One ad-hoc interpreter run with no
``ASL_STATE_DIR`` was enough to halt this host, which is why resolution is now
blocked rather than merely watched.

Two functions resolve the state directory, and both are wrapped:

* ``asl.state.get_state_dir`` -- the product resolver, which also ``mkdir``s. The
  guard checks *before* calling it when no override is configured, so a refused
  resolution never creates the directory either.
* ``asl.core.tokens.core_state_dir`` -- the trusted core's independent resolver
  (it deliberately does not import the rest of ASL, so wrapping only the other
  one would leave a hole).

Because callers bind the function at import time
(``from asl.state import get_state_dir``), the guard re-points every module that
holds the unguarded object, and re-sweeps after collection. A module that
imports under a different local name is the one shape this cannot reach; the
wrapper is also installed on the source module, so an attribute lookup at call
time is covered.

A test that genuinely has to exercise the platform-default branch --
``test_state_dir_without_override_uses_the_platform_default`` -- carries
``pytest.mark.real_state_dir(reason=...)``. The reason is mandatory: an
exemption nobody has to justify is a silent hole.
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from typing import Any

STATE_DIR_ENV = "ASL_STATE_DIR"

#: ``(module, attribute)`` pairs that resolve the state directory.
RESOLVERS = (("asl.state", "get_state_dir"), ("asl.core.tokens", "core_state_dir"))

GUARD_ATTR = "_asl_state_dir_guard"

#: The operator's directory, supplied by conftest at session start, and the node
#: currently under setup/call/teardown.
_operator_state_dir: Path | None = None
_active_node: dict[str, Any] = {"node": None}


class RealStateDirResolved(RuntimeError):
    """A test resolved the operator's live state directory."""


def note_node(node: Any) -> None:
    """Record the node under setup/teardown so a violation can name its test."""
    _active_node["node"] = node


def platform_default_state_dir() -> Path:
    """Where ASL stores state when ``ASL_STATE_DIR`` is unset.

    Read live, because that is what the resolver would return: a test that has
    pointed ``LOCALAPPDATA`` or ``XDG_DATA_HOME`` at a temp directory is
    exercising the same branch against that temp directory, and is left alone.
    """
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", str(Path(home) / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = str(Path(home) / "Library" / "Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME", str(Path(home) / ".local" / "share"))
    return Path(base) / "asl"


def _forbidden_dirs() -> list[Path]:
    """The operator's directory, captured by conftest at session start.

    Deliberately *not* recomputed from the live environment: a test that moves
    ``LOCALAPPDATA`` to a temp directory has moved the default with it, and the
    guard must then allow ``<tmp>/asl`` -- which a live recomputation would
    refuse, because the new default equals the path under test.
    """
    return [_operator_state_dir] if _operator_state_dir is not None else []


def _same_or_inside(path: Path, top: Path) -> bool:
    try:
        return Path(path).resolve().is_relative_to(Path(top).resolve())
    except OSError:
        return False


def _refuse(directory: Path) -> None:
    node = _active_node["node"]
    exemption = node.get_closest_marker("real_state_dir") if node is not None else None
    if exemption is not None:
        reason = (exemption.kwargs or {}).get("reason")
        if not reason:
            raise RealStateDirResolved(
                f"{getattr(node, 'nodeid', 'collection')} is exempted from the real "
                "state directory guard without a reason. Pass "
                f"real_state_dir(reason='...') and say why it must resolve {directory}."
            )
        return
    raise RealStateDirResolved(
        f"{getattr(node, 'nodeid', 'collection')} resolved the operator's live ASL "
        f"state directory {directory}. That is not a fixture: it holds the real "
        "audit chain, signing key and kill switch, and opening it can trip the "
        "fail-closed audit guard on the host. Give the test its own directory "
        "(monkeypatch.setenv('ASL_STATE_DIR', str(tmp_path))), or exempt a test "
        "that must exercise the platform default with "
        "real_state_dir(reason=...)."
    )


def _check(path: Path) -> Path:
    for forbidden in _forbidden_dirs():
        if _same_or_inside(path, forbidden):
            _refuse(forbidden)
    return path


def _make_guarded(original):
    def guarded():
        if not os.environ.get(STATE_DIR_ENV):
            # No override means the platform default is what would come back, so
            # refuse before calling the real resolver -- it would create the dir.
            _check(platform_default_state_dir())
        return _check(Path(original()))

    guarded.__name__ = getattr(original, "__name__", "state_dir")
    guarded.__qualname__ = getattr(original, "__qualname__", guarded.__name__)
    guarded.__doc__ = getattr(original, "__doc__", None)
    setattr(guarded, GUARD_ATTR, True)
    guarded._unguarded = original
    return guarded


def install(operator_state_dir: Path) -> None:
    """Wrap both resolvers and re-point every module holding the originals."""
    global _operator_state_dir
    _operator_state_dir = Path(operator_state_dir)
    for module_name, attr in RESOLVERS:
        module = importlib.import_module(module_name)
        current = getattr(module, attr)
        if getattr(current, GUARD_ATTR, False):
            continue
        setattr(module, attr, _make_guarded(current))
    rebind()


def rebind() -> None:
    """Re-point modules imported since the last sweep.

    Called again from ``pytest_collection_modifyitems``, once every test module
    has been imported. Identity against the *unguarded* object is what makes this
    safe: nothing but an original binding is ever replaced.
    """
    for module_name, attr in RESOLVERS:
        module = importlib.import_module(module_name)
        guarded = getattr(module, attr)
        if not getattr(guarded, GUARD_ATTR, False):
            continue
        original = guarded._unguarded
        for loaded in list(sys.modules.values()):
            if loaded is None or loaded is module:
                continue
            if getattr(loaded, attr, None) is original:
                setattr(loaded, attr, guarded)
