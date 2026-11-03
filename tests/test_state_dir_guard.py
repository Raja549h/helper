"""Step 0.4: the pytest guard that refuses to resolve the operator's state dir.

``tests/state_dir_guard.py`` is wired in from ``tests/conftest.py``. These tests
are the regression pin for the guard itself: an untested hygiene fixture is a
fixture that quietly stops working, and the incident it exists to prevent (an
import that opens the live chain and trips the fail-closed audit guard) only
shows up on the operator's machine, not in CI.
"""

import os
from pathlib import Path

import pytest

from tests.state_dir_guard import (
    GUARD_ATTR,
    RealStateDirResolved,
    platform_default_state_dir,
)


def _state_dir_module():
    import asl.state

    return asl.state


def _core_tokens_module():
    import asl.core.tokens

    return asl.core.tokens


class TestTheGuardRefusesTheOperatorDirectory:
    def test_clearing_the_override_is_refused_and_names_the_test(self, monkeypatch):
        monkeypatch.delenv("ASL_STATE_DIR", raising=False)
        get_state_dir = _state_dir_module().get_state_dir
        with pytest.raises(RealStateDirResolved) as excinfo:
            get_state_dir()
        message = str(excinfo.value)
        assert "test_clearing_the_override_is_refused_and_names_the_test" in message
        assert "live ASL state directory" in message

    def test_a_state_dir_nested_inside_the_operator_directory_is_refused(self, monkeypatch, tmp_path):
        monkeypatch.setenv("ASL_STATE_DIR", str(platform_default_state_dir() / "nested"))
        with pytest.raises(RealStateDirResolved, match="live ASL state directory"):
            _state_dir_module().get_state_dir()

    def test_the_core_resolver_is_guarded_as_well(self, monkeypatch):
        """The trusted core resolves the directory independently, so it is wrapped too."""
        monkeypatch.delenv("ASL_STATE_DIR", raising=False)
        core_state_dir = _core_tokens_module().core_state_dir
        assert getattr(core_state_dir, GUARD_ATTR, False), "core_state_dir is not guarded"
        with pytest.raises(RealStateDirResolved, match="live ASL state directory"):
            core_state_dir()

    @pytest.mark.real_state_dir
    def test_an_exemption_without_a_reason_is_still_refused(self, monkeypatch):
        """``real_state_dir`` must be justified, or it is a silent hole."""
        monkeypatch.delenv("ASL_STATE_DIR", raising=False)
        with pytest.raises(RealStateDirResolved, match="without a reason"):
            _state_dir_module().get_state_dir()


class TestTheGuardLeavesIsolatedTestsAlone:
    def test_a_temporary_override_is_returned_unchanged(self, monkeypatch, tmp_path):
        monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path / "state"))
        assert _state_dir_module().get_state_dir() == tmp_path / "state"

    def test_the_override_is_honoured_when_it_mimics_the_default_shape(self, monkeypatch, tmp_path):
        """A temp dir that *looks* like the operator path is still a temp dir."""
        monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path / "asl"))
        assert _state_dir_module().get_state_dir() == tmp_path / "asl"

    def test_a_temp_localappdata_makes_that_the_platform_default(self, monkeypatch, tmp_path):
        """The guard follows the environment, so redirected bases are test dirs."""
        monkeypatch.delenv("ASL_STATE_DIR", raising=False)
        if os.name == "nt":
            monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
        else:
            monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        assert platform_default_state_dir() == tmp_path / "asl"
        assert _state_dir_module().get_state_dir() == tmp_path / "asl"


class TestTheGuardReachesEveryBinding:
    def test_modules_that_imported_the_resolver_at_module_scope_are_repointed(self):
        """``asl.config`` does ``from asl.state import get_state_dir``.

        Patching only ``asl.state`` would leave that binding unguarded, and
        ``asl.config`` is exactly where the audit log path is resolved.
        """
        import asl.config

        assert getattr(asl.config.get_state_dir, GUARD_ATTR, False), (
            "asl.config still holds the unguarded resolver; the sweep missed it"
        )

    def test_the_guard_wraps_rather_than_replaces_the_resolution(self, monkeypatch, tmp_path):
        """Same directory, same creation behaviour -- only the refusal is new."""
        target = tmp_path / "wrapped"
        monkeypatch.setenv("ASL_STATE_DIR", str(target))
        resolved = _state_dir_module().get_state_dir()
        assert resolved == target
        assert Path(resolved).is_dir(), "get_state_dir must still create the directory"
