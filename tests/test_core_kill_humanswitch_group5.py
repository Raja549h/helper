"""Regression tests for Group 5, item 5.4: core/kill.py HumanSwitch.

Defect fixed: HumanSwitch defaulted ``authorized_user`` to
``os.environ.get("ASL_HUMAN_SWITCH_USER", "root")``. It now requires an
explicit configuration and raises :class:`KillError` otherwise.
"""

import os
import tempfile

import pytest

from asl.core.kill import HumanSwitch, KillError


def test_human_switch_requires_explicit_authorized_user():
    """No authorized_user (None or omitted) must raise KillError, never default
    to "root" or any other OS user."""
    for authorized_user in (None,):
        with pytest.raises(KillError, match="explicit authorized_user"):
            HumanSwitch("/tmp/nonexistent_switch", authorized_user=authorized_user)


def test_human_switch_accepts_explicit_authorized_user():
    """An explicitly configured authorized_user is stored as-is."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as fh:
        fh.write(b"halt")
        path = fh.name
    try:
        hs = HumanSwitch(path, authorized_user="designated-operator")
        assert hs._authorized_user == "designated-operator"
    finally:
        os.unlink(path)


def test_human_switch_empty_string_rejected():
    """An empty-string authorized_user is also rejected (defensive)."""
    with pytest.raises(KillError, match="explicit authorized_user"):
        HumanSwitch("/tmp/nonexistent_switch", authorized_user="")


def test_human_switch_ignores_the_environment_variable(monkeypatch):
    """ASL_HUMAN_SWITCH_USER no longer selects the operator: the environment is
    not configuration an operator explicitly applied to this switch."""
    monkeypatch.setenv("ASL_HUMAN_SWITCH_USER", "alice")
    with pytest.raises(KillError, match="explicit authorized_user"):
        HumanSwitch("/tmp/nonexistent_switch")
    assert HumanSwitch("/tmp/nonexistent_switch", authorized_user="bob")._authorized_user == "bob"
