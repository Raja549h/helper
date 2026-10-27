"""P12: a staging sandbox for proposing a fix, never for shipping one.

Owned assets get a *proposal*: the patched file, as a unified diff, produced
against a copy of the tree in a staging directory, with whatever test command
the caller supplies run **inside that staging copy**. The production tree is
never touched — :meth:`RemediationSandbox.apply_to_production` refuses by
construction, so "it looked fine in staging" can never become "it shipped".

Standard library only.
"""

from __future__ import annotations

import difflib
import shutil
import subprocess  # nosec: B404 - the caller supplies argv; no shell is ever used
import sys
from dataclasses import dataclass, field
from pathlib import Path


class RemediationError(ValueError):
    """The sandbox refused the operation. Fail closed."""


class ProductionApplyRefused(PermissionError):
    """Shipping a proposal is not something this module will ever do."""


def _safe_relative(path) -> Path:
    """Reject absolute paths and anything that climbs out of the sandbox."""
    candidate = Path(str(path))
    if candidate.is_absolute() or ".." in candidate.parts:
        raise RemediationError(f"refusing a path outside the staging tree: {path}")
    return candidate


@dataclass
class PatchProposal:
    """One proposed change, as the diff a reviewer would read."""

    relpath: str
    path: str
    diff: str
    hunks: int

    @property
    def empty(self) -> bool:
        return not self.diff


@dataclass
class TestRun:
    """What the tests said, run against the staging copy only."""

    ok: bool
    command: list
    output: str
    returncode: int


@dataclass
class RemediationSandbox:
    """A staging copy of a tree where proposals are made and tested."""

    source: Path
    staging: Path
    _staged: bool = field(default=False, init=False)

    @property
    def staged(self) -> bool:
        return self._staged

    # -- staging -----------------------------------------------------------

    def stage(self) -> Path:
        """Copy ``source`` into ``staging``. The production tree is read only."""
        source = Path(self.source)
        staging = Path(self.staging)
        if not source.exists():
            raise RemediationError(f"no such source tree: {source}")
        if source.resolve() == staging.resolve():
            raise RemediationError("staging must not be the production tree")
        if staging.exists():
            if staging.is_dir():
                shutil.rmtree(staging)
            else:
                staging.unlink()
        shutil.copytree(source, staging)
        self._staged = True
        return staging

    def _in_staging(self, relpath) -> Path:
        if not self._staged:
            raise RemediationError("stage() the tree before proposing a change")
        target = Path(self.staging) / _safe_relative(relpath)
        return target

    # -- proposing ---------------------------------------------------------

    def propose(self, relpath: str, old: str, new: str) -> PatchProposal:
        """Rewrite one file in staging and return the unified diff.

        ``old`` must match exactly: a proposal is written against the tree as
        it is, so a stale expectation is a refusal rather than a silent
        rewrite of a file that has moved on.
        """
        target = self._in_staging(relpath)
        if not target.exists():
            raise RemediationError(f"no such file in staging: {relpath}")
        before = target.read_text(encoding="utf-8")
        if old not in before:
            raise RemediationError(f"the text to replace is not present in {relpath}")
        after = before.replace(old, new, 1)
        diff = "".join(
            difflib.unified_diff(
                before.splitlines(keepends=True),
                after.splitlines(keepends=True),
                fromfile=f"a/{relpath}",
                tofile=f"b/{relpath}",
            )
        )
        target.write_text(after, encoding="utf-8")
        return PatchProposal(
            relpath=str(relpath),
            path=str(target),
            diff=diff,
            hunks=diff.count("\n@@"),
        )

    def read(self, relpath: str) -> str:
        return self._in_staging(relpath).read_text(encoding="utf-8")

    def is_production(self, path) -> bool:
        """True when ``path`` is the real tree rather than the staging copy."""
        try:
            return Path(path).resolve() == Path(self.source).resolve()
        except OSError:  # pragma: no cover - unresolvable path is not production
            return False

    # -- testing -----------------------------------------------------------

    def run_tests(self, command, *, timeout: float = 120.0) -> TestRun:
        """Run ``command`` with the staging copy as its working directory."""
        if not self._staged:
            raise RemediationError("stage() the tree before running tests")
        argv = [str(part) for part in command]
        if not argv:
            raise RemediationError("a test command is required")
        try:
            completed = subprocess.run(  # noqa: S603 - caller-supplied argv, no shell  # nosec: B603
                argv,
                cwd=str(self.staging),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return TestRun(ok=False, command=argv, output=str(exc), returncode=-1)
        output = (completed.stdout or "") + (completed.stderr or "")
        return TestRun(
            ok=completed.returncode == 0,
            command=argv,
            output=output[-8000:],
            returncode=completed.returncode,
        )

    @staticmethod
    def default_test_command() -> list[str]:
        """A compile check: cheap, honest, and available on any host."""
        return [sys.executable, "-m", "compileall", "-q", "."]

    # -- the door that stays shut -----------------------------------------

    def apply_to_production(self, target=None) -> None:
        """Never ships a proposal. Always raises, whatever the target."""
        raise ProductionApplyRefused(
            "ASL proposes patches; it does not apply them. Review the diff and "
            "apply it out of band."
        )
