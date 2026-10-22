"""Calling a plug-in with a bound.

A plug point that calls out to an extension must not be able to hang the
safety layer. Every host that owns such a call runs it with a timeout, and a
plug-in that overruns is treated as a broken plug-in: the host denies.

The call runs on a daemon thread, so a plug-in that never returns does not
keep the process alive.

Standard library only.
"""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable


class BoundedCallTimeout(Exception):
    """The plug-in did not finish within its bound."""


def call_with_timeout(
    fn: Callable[..., Any],
    timeout: float,
    *args,
    default: Any = None,
    **kwargs,
) -> Any:
    """Call ``fn`` and give up after ``timeout`` seconds.

    Raises :class:`BoundedCallTimeout` when the call overruns, so the caller
    can fail closed.
    """
    if timeout is None or timeout <= 0:
        raise ValueError("timeout must be positive")
    box: dict = {}

    def runner():
        try:
            box["value"] = fn(*args, **kwargs)
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            box["error"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise BoundedCallTimeout(f"the plug-in did not finish within {timeout} seconds")
    if "error" in box:
        raise box["error"]
    return box.get("value", default)
