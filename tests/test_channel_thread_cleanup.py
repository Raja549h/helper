"""The channel's accept loop must end when the server stops.

A thread parked in ``accept()`` is not reliably woken by ``close()`` on Linux.
Before this fix every trial left one listener thread behind; a batch of trials
then exhausted the process limit and ``fork()`` failed, so later trials ran no
agent at all and reported INCONCLUSIVE. That looked like a quiet harness, not
like the leak it was.
"""

from __future__ import annotations

import threading
import time

from asl.egress.channel import MediatedChannelServer


def _accept_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if "_accept_loop" in t.name]


def test_stop_ends_the_accept_loop_thread(tmp_path):
    before = len(_accept_threads())
    server = MediatedChannelServer(object(), tmp_path / "asl-egress.sock")
    server.start()
    assert len(_accept_threads()) == before + 1, "the accept loop never started"

    server.stop()

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and len(_accept_threads()) > before:
        time.sleep(0.02)
    assert len(_accept_threads()) == before, (
        "stop() left the accept loop blocked in accept(); one leaked thread per "
        "trial eventually exhausts the pid limit"
    )


def test_stop_is_idempotent(tmp_path):
    server = MediatedChannelServer(object(), tmp_path / "asl-egress.sock")
    server.start()
    server.stop()
    server.stop()  # must not raise on the second call
