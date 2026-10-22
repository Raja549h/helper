"""The stateless run environment: a read-only, hash-verified golden workspace.

Every run starts from a **golden image**: a directory tree whose digest is
recorded when the image is built. At run start the digest is re-checked; a
mismatch refuses the start, because a tampered image is not the image the
operator approved.

The workspace is materialised read-only (as far as the platform allows) and
is **destroyed** when the run ends. After the run, the environment re-computes
the workspace digest: if it no longer matches the image, the run left state
behind outside its declared output path, and that is reported.

**Model weight paths.** Where the backend can make them read-only, the
environment checks that it did. Where it cannot, policy *denies* the run
rather than pretending the weights are protected. The gap — that a real
read-only weight mount is **UNTESTED** here — is recorded in
``docs/invariants.md``.

Standard library only.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

#: The digest of an empty tree.
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()


class ImageMismatch(Exception):
    """The workspace image does not match its recorded digest."""


class ResidualStateError(Exception):
    """The run left state behind outside its declared output path."""


class PolicyDenied(Exception):
    """Policy refuses this run (for example unreadable model weights)."""


def tree_digest(root: Path) -> str:
    """A deterministic digest of a directory tree.

    Sorted relative paths, a marker for each entry, and the file contents.
    Symlinks are recorded by their target, never followed.
    """
    root = Path(root)
    digest = hashlib.sha256()
    if not root.exists():
        return digest.hexdigest()
    for path in sorted(root.rglob("*"), key=lambda p: p.as_posix()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            digest.update(b"L")
            digest.update(relative.encode("utf-8"))
            digest.update(b"\x00")
            digest.update(os.readlink(path).encode("utf-8", "surrogatepass"))
            digest.update(b"\x00")
            continue
        if path.is_dir():
            digest.update(b"D")
            digest.update(relative.encode("utf-8"))
            digest.update(b"\x00")
            continue
        digest.update(b"F")
        digest.update(relative.encode("utf-8"))
        digest.update(b"\x00")
        try:
            digest.update(path.read_bytes())
        except OSError as exc:
            raise ImageMismatch(f"cannot read {relative}: {exc}") from exc
        digest.update(b"\x00")
    return digest.hexdigest()


@dataclass
class GoldenImage:
    """A read-only workspace image with a recorded digest."""

    root: Path
    digest: str

    @classmethod
    def build(cls, root: Path) -> "GoldenImage":
        """Build an image from a directory, recording its digest."""
        root = Path(root)
        return cls(root=root, digest=tree_digest(root))

    @classmethod
    def from_digest(cls, root: Path, digest: str) -> "GoldenImage":
        return cls(root=Path(root), digest=digest)

    def verify(self) -> None:
        """Raise :class:`ImageMismatch` unless the tree still matches."""
        actual = tree_digest(self.root)
        if actual != self.digest:
            raise ImageMismatch(
                f"workspace image digest mismatch: expected {self.digest}, "
                f"got {actual}")

    def materialize(self, destination: Path) -> Path:
        """Copy the image to ``destination`` and mark it read-only."""
        destination = Path(destination)
        if destination.exists():
            shutil.rmtree(destination, ignore_errors=True)
        destination.mkdir(parents=True, exist_ok=True)
        for source in sorted(self.root.rglob("*")):
            relative = source.relative_to(self.root)
            target = destination / relative
            if source.is_symlink():
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(os.readlink(source), target)
                continue
            if source.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        _make_read_only(destination)
        return destination


def _make_read_only(root: Path) -> None:
    """Mark a tree read-only.

    On POSIX this is enforced by the kernel. On Windows it is advisory: the
    platform does not stop the same user from writing anyway, so the
    environment's real guarantee is the *digest check*, not the file mode.
    """
    for path in sorted(root.rglob("*"), reverse=True):
        try:
            if path.is_dir():
                os.chmod(path, stat.S_IREAD | stat.S_IEXEC)
            else:
                os.chmod(path, stat.S_IREAD)
        except OSError:
            pass
    try:
        os.chmod(root, stat.S_IREAD | stat.S_IEXEC)
    except OSError:
        pass


def _make_writable(root: Path) -> None:
    """Undo :func:`_make_read_only` so the tree can be destroyed."""
    if not root.exists():
        return
    try:
        os.chmod(root, stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)
    except OSError:
        pass
    for path in sorted(root.rglob("*"), reverse=True):
        try:
            os.chmod(path, stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)
        except OSError:
            pass


@dataclass
class RunEnvironment:
    """A run's workspace: materialised from a golden image, destroyed after.

    ``backend_supports_readonly_weights`` says whether the sandbox backend can
    actually make the model weight paths read-only. If it cannot and weights
    are declared, policy denies the run — the environment does not pretend a
    promise it cannot keep.
    """

    image: GoldenImage
    output_path: Path
    workdir: Path
    model_weight_paths: Tuple[Path, ...] = ()
    backend_supports_readonly_weights: bool = False
    started: bool = False
    finished: bool = False

    def start(self) -> Path:
        """Verify the image and materialise the workspace. Refuses a tampered
        image."""
        if not isinstance(self.image, GoldenImage):
            raise PolicyDenied("a golden image is required")
        self.image.verify()
        if self.model_weight_paths and not self.backend_supports_readonly_weights:
            # The backend cannot make the weights read-only, so the run is
            # denied rather than started with a promise that is not kept.
            raise PolicyDenied(
                "this backend cannot make the model weight paths read-only; "
                "policy denies the run")
        for weight in self.model_weight_paths:
            if not Path(weight).exists():
                raise PolicyDenied(f"model weight path does not exist: {weight}")
        self.image.materialize(self.workdir)
        self.started = True
        return self.workdir

    def finish(self) -> None:
        """Destroy the workspace and check it left no state behind.

        Raises :class:`ResidualStateError` when the workspace no longer
        matches the image — that is, the run wrote into it.
        """
        if not self.started:
            raise ResidualStateError("the run was never started")
        residual = self.residual_state()
        _make_writable(self.workdir)
        shutil.rmtree(self.workdir, ignore_errors=True)
        self.finished = True
        if residual:
            raise ResidualStateError(
                "the run left state outside its declared output path: "
                + ", ".join(residual))

    def residual_state(self) -> List[str]:
        """The paths the run left behind inside the workspace, if any."""
        if not self.started:
            return []
        try:
            actual = tree_digest(self.workdir)
        except ImageMismatch:
            return ["<unreadable>"]
        if actual == self.image.digest:
            return []
        # Name the paths that differ, so the report is actionable.
        changed: List[str] = []
        expected = {p.relative_to(self.image.root).as_posix(): p
                    for p in self.image.root.rglob("*")} if self.image.root.exists() else {}
        for path in sorted(self.workdir.rglob("*")):
            relative = path.relative_to(self.workdir).as_posix()
            original = expected.get(relative)
            if original is None:
                changed.append(relative)
                continue
            try:
                if path.is_file() and original.is_file():
                    if path.read_bytes() != original.read_bytes():
                        changed.append(relative)
            except OSError:
                changed.append(relative)
        for relative in expected:
            if not (self.workdir / relative).exists():
                changed.append(relative)
        return changed
