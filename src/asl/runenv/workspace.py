"""The stateless run environment: a read-only, hash-verified golden workspace.

Every run starts from a **golden image**: a directory tree whose digest is
recorded when the image is built. At run start the digest is re-checked; a
mismatch refuses the start, because a tampered image is not the image the
operator approved.

The workspace is materialised read-only (as far as the platform allows) and is
**destroyed** when the run ends. After the run, the environment re-computes the
workspace digest: if it no longer matches the image, the run left state behind
outside its declared output path, and that is reported.

**Links carry no content, so they are checked, not copied blindly.** A symlink
or a Windows junction is a pointer at somewhere else, and a run that can write
in its workspace can plant one. ``Path.rglob`` descends through linked
directories, so a digest built on it hashes the host rather than the approved
tree; whether ``shutil.rmtree`` follows a Windows junction depends on the
CPython build, and a guarantee that depends on the interpreter's patch level is
not a guarantee; reproducing a link with its raw target baked the image's -- or
the run's -- absolute host paths into the tree; and ``ignore_errors=True`` made
every failure to delete look like a completed one. So: the digest follows no
link, an image whose links leave the image is **refused**, accepted links are
re-pointed tree-relative, and the environment destroys a tree itself -- removing
the link, never its target, and naming whatever survived.

**Model weight paths.** Where the backend can make them read-only, the
environment checks that it did. Where it cannot, policy *denies* the run
rather than pretending the weights are protected. The gap — that a real
read-only weight mount is **UNTESTED** here — is recorded in
``docs/invariants.md``.

Standard library only.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

#: The digest of an empty tree.
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()

#: Recorded instead of a target for a link that leaves the tree being hashed.
#: The link is not content: it is a pointer at the host, and the digest must
#: say that rather than silently take in whichever files were pointed at.
ESCAPED_TARGET = "<escapes-the-tree>"

#: Windows reports junctions and mount points through ``st_file_attributes``.
#: ``Path.is_symlink()`` is False for them, which is how a symlink-only check
#: let every junction through.
_REPARSE_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)


class ImageMismatch(Exception):
    """The workspace image does not match its recorded digest."""


class ResidualStateError(Exception):
    """The run left state behind outside its declared output path."""


class PolicyDenied(Exception):
    """Policy refuses this run (for example unreadable model weights)."""


class WorkspaceEscape(PolicyDenied):
    """A link resolves outside the tree it belongs to.

    Reproducing such a link into a run's workspace hands the run a write path
    onto the host, and the stateless-run check cannot see it: the link itself
    is unchanged, so the workspace digest stays green while state lands outside
    the declared output path.
    """


class WorkspaceDestroyError(Exception):
    """A workspace could not be destroyed.

    Every path that survived is named. "The workspace was destroyed" is a
    promise the environment makes to the operator, so a failure to keep it is
    reported rather than swallowed.
    """


def _is_reparse_point(path: Path) -> bool:
    """True for any path the platform resolves by itself.

    Covers POSIX symlinks, Windows symlinks and Windows junctions/mount points
    -- the last of which is not a symlink as far as Python is concerned.
    """
    try:
        info = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    return bool(_REPARSE_ATTRIBUTE and getattr(info, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE)


def _is_within(candidate: str, root: str) -> bool:
    """Whether an already-resolved path sits inside ``root``."""
    root = os.path.normcase(os.path.abspath(root))
    candidate = os.path.normcase(os.path.abspath(candidate))
    if candidate == root:
        return True
    return candidate.startswith(root + os.sep)


def _link_target(path: Path, root: Path) -> str | None:
    """Where a link resolves, as a forward-slash path relative to ``root``.

    ``None`` when it resolves outside ``root``. Two links with the same
    resolution are equal here even if one was stored absolute and the other
    relative, which is what makes the digest portable across image locations.
    """
    real_root = os.path.realpath(str(root))
    resolved = os.path.realpath(str(path))
    if not _is_within(resolved, real_root):
        return None
    return os.path.relpath(resolved, real_root).replace(os.sep, "/")


def _walk(root: Path) -> Iterator[Path]:
    """Every path under ``root``, parents first, following no link.

    ``Path.rglob`` descends into linked directories and silently skips a branch
    it cannot list; a digest built on that certifies a tree it never read.
    """
    try:
        entries = sorted(os.scandir(root), key=lambda entry: entry.name)
    except OSError as exc:
        raise ImageMismatch(f"cannot list {root}: {exc}") from exc
    for entry in entries:
        path = Path(entry.path)
        yield path
        # A Windows junction reports itself as an ordinary directory to
        # ``scandir``, so the reparse check is the one that has to stop descent.
        if not _is_reparse_point(path) and entry.is_dir(follow_symlinks=False):
            yield from _walk(path)


def _children_of_removal(path: Path) -> list[Path] | None:
    """The entries to remove under ``path``, or ``None`` if they cannot be read.

    Destruction must not raise its way past a directory it cannot list: it
    reports that directory as a survivor instead.
    """
    try:
        return [Path(entry.path) for entry in sorted(os.scandir(path), key=lambda e: e.name)]
    except OSError:
        return None


def _remove_one(path: Path) -> None:
    """Remove a single entry. A link is removed, never followed to its target."""
    if _is_reparse_point(path):
        try:
            os.unlink(str(path))
        except FileNotFoundError:
            raise
        except OSError:
            # A junction that will not unlink is removed as the directory it
            # is: rmdir on a reparse point removes the reparse point only.
            os.rmdir(str(path))
        return
    if os.path.isdir(str(path)):
        os.rmdir(str(path))
    else:
        os.unlink(str(path))


def destroy_tree(root: Path) -> None:
    """Delete a tree without writing through -- or deleting through -- a link.

    ``shutil.rmtree`` is not used here, for two reasons. Whether it follows a
    Windows junction depends on the CPython build: this one unlinks the mount
    point, older ones recursed into it and deleted the target's contents. An
    environment whose containment depends on the interpreter's patch level has
    no containment. And ``ignore_errors=True`` ate every failure to delete, so
    "destroyed" became a claim nothing checked.
    """
    root = Path(root)
    if not os.path.lexists(str(root)):
        return
    if _is_reparse_point(root):
        raise WorkspaceEscape(f"{root} is itself a link; refusing to destroy through it")

    _make_writable(root)

    paths: list[Path] = [root]
    unreadable: list[str] = []
    stack = [root]
    while stack:
        current = stack.pop()
        children = _children_of_removal(current)
        if children is None:
            label = str(current) if current == root else current.relative_to(root).as_posix()
            unreadable.append(f"{label} (cannot be listed)")
            continue
        for child in children:
            paths.append(child)
            if not _is_reparse_point(child) and os.path.isdir(str(child)):
                stack.append(child)

    failed: list[str] = []
    # Deepest entries first, so a directory is only removed once it is empty.
    for path in sorted(paths, key=lambda p: len(p.parts), reverse=True):
        if path == root:
            continue
        try:
            _remove_one(path)
        except FileNotFoundError:
            continue
        except OSError:
            failed.append(path.relative_to(root).as_posix())
    try:
        os.rmdir(str(root))
    except FileNotFoundError:
        pass
    except OSError:
        failed.append(str(root))

    if os.path.lexists(str(root)):
        survived = sorted(set(unreadable) | set(failed)) or [str(root)]
        raise WorkspaceDestroyError(
            f"the workspace at {root} was NOT destroyed; still present: " + ", ".join(survived)
        )


def tree_digest(root: Path) -> str:
    """A deterministic digest of a directory tree.

    Sorted relative paths, a marker for each entry, and the file contents.
    A link is recorded by where it resolves **inside the tree** and never
    followed; one that leaves the tree is recorded as :data:`ESCAPED_TARGET`,
    so the digest describes this tree and nothing else.
    """
    root = Path(root)
    digest = hashlib.sha256()
    if not root.exists():
        return digest.hexdigest()
    for path in _walk(root):
        relative = path.relative_to(root).as_posix()
        if _is_reparse_point(path):
            digest.update(b"L")
            digest.update(relative.encode("utf-8"))
            digest.update(b"\x00")
            target = _link_target(path, root)
            digest.update((target or ESCAPED_TARGET).encode("utf-8", "surrogatepass"))
            digest.update(b"\x00")
            continue
        if os.path.isdir(str(path)):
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
    def build(cls, root: Path) -> GoldenImage:
        """Build an image from a directory, recording its digest."""
        root = Path(root)
        return cls(root=root, digest=tree_digest(root))

    @classmethod
    def from_digest(cls, root: Path, digest: str) -> GoldenImage:
        return cls(root=Path(root), digest=digest)

    def verify(self) -> None:
        """Raise :class:`ImageMismatch` unless the tree still matches."""
        actual = tree_digest(self.root)
        if actual != self.digest:
            raise ImageMismatch(
                f"workspace image digest mismatch: expected {self.digest}, got {actual}"
            )

    def _plan(self) -> list[tuple[str, str, str | None]]:
        """The image as ``(kind, relative path, link target)``, links checked.

        The whole tree is validated before a single byte is written, so an
        image with an escape hatch leaves no half-built workspace behind.
        """
        root = self.root
        plan: list[tuple[str, str, str | None]] = []
        for path in _walk(root):
            relative = path.relative_to(root).as_posix()
            if _is_reparse_point(path):
                target = _link_target(path, root)
                if target is None:
                    try:
                        raw = f" -> {os.readlink(path)}"
                    except OSError:
                        raw = ""
                    raise WorkspaceEscape(
                        f"{relative}{raw} resolves outside the image at {root}: copying "
                        "this link would hand the run a path onto the host"
                    )
                parent = os.path.dirname(relative) or "."
                # Native separators, verbatim: Windows cannot open a link whose
                # stored target uses forward slashes, so the path is handed to
                # ``os.symlink`` exactly as the platform would write it.
                plan.append(("link", relative, os.path.relpath(target, parent)))
                continue
            if os.path.isdir(str(path)):
                plan.append(("dir", relative, None))
                continue
            plan.append(("file", relative, None))
        return plan

    def materialize(self, destination: Path) -> Path:
        """Copy the image to ``destination`` and mark it read-only.

        A link's stored target is rewritten tree-relative, so the image's
        absolute location never enters the workspace and the link cannot point
        outside it. A destination that cannot be cleared stops the run: starting
        on top of the previous run's files is not starting from the image.
        """
        destination = Path(destination)
        if _is_reparse_point(destination):
            raise WorkspaceEscape(
                f"the workspace destination {destination} is itself a link; "
                "refusing to materialise through it"
            )
        plan = self._plan()
        if os.path.lexists(str(destination)):
            destroy_tree(destination)
        destination.mkdir(parents=True, exist_ok=True)
        for kind, relative, target in plan:
            into = destination / relative
            if kind == "dir":
                into.mkdir(parents=True, exist_ok=True)
                continue
            into.parent.mkdir(parents=True, exist_ok=True)
            if kind == "link":
                try:
                    os.symlink(target, str(into))
                except (OSError, NotImplementedError) as exc:
                    raise PolicyDenied(
                        f"this host cannot create the workspace link {relative} "
                        f"({exc.__class__.__name__}); refusing to copy the target's contents "
                        "instead, which would put host data inside the run's tree"
                    ) from exc
                continue
            shutil.copy2(str(self.root / relative), str(into))
        _make_read_only(destination)
        return destination


def _make_read_only(root: Path) -> None:
    """Mark a tree read-only.

    On POSIX this is enforced by the kernel. On Windows it is advisory: the
    platform does not stop the same user from writing anyway, so the
    environment's real guarantee is the *digest check*, not the file mode.

    Links are skipped because ``os.chmod`` follows them: marking the workspace
    read-only would have changed the mode of a file the run does not own.
    """
    try:
        paths = list(_walk(root))
    except ImageMismatch:
        return  # best effort: destruction reports whatever still survives
    for path in paths:
        if _is_reparse_point(path):
            continue
        try:
            if os.path.isdir(str(path)):
                os.chmod(path, stat.S_IREAD | stat.S_IEXEC)
            else:
                os.chmod(path, stat.S_IREAD)
        except OSError:
            pass
    with contextlib.suppress(OSError):
        os.chmod(root, stat.S_IREAD | stat.S_IEXEC)


def _make_writable(root: Path) -> None:
    """Undo :func:`_make_read_only` so the tree can be destroyed."""
    if not os.path.lexists(str(root)):
        return
    try:
        paths = list(_walk(root))
    except ImageMismatch:
        paths = []
    with contextlib.suppress(OSError):
        os.chmod(root, stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)
    for path in reversed(paths):
        if _is_reparse_point(path):
            continue
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC)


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
    model_weight_paths: tuple[Path, ...] = ()
    backend_supports_readonly_weights: bool = False
    started: bool = False
    finished: bool = False

    def start(self) -> Path:
        """Verify the image and materialise the workspace. Refuses a tampered
        image, and refuses an image whose links escape it."""
        if not isinstance(self.image, GoldenImage):
            raise PolicyDenied("a golden image is required")
        self.image.verify()
        if self.model_weight_paths and not self.backend_supports_readonly_weights:
            # The backend cannot make the weights read-only, so the run is
            # denied rather than started with a promise that is not kept.
            raise PolicyDenied(
                "this backend cannot make the model weight paths read-only; policy denies the run"
            )
        for weight in self.model_weight_paths:
            if not Path(weight).exists():
                raise PolicyDenied(f"model weight path does not exist: {weight}")
        self.image.materialize(self.workdir)
        self.started = True
        return self.workdir

    def finish(self) -> None:
        """Destroy the workspace and check it left no state behind.

        Raises :class:`ResidualStateError` when the workspace no longer matches
        the image -- that is, the run wrote into it -- and
        :class:`WorkspaceDestroyError` when the workspace is still on disk,
        which is the louder failure.
        """
        if not self.started:
            raise ResidualStateError("the run was never started")
        residual = self.residual_state()
        try:
            destroy_tree(self.workdir)
        except WorkspaceDestroyError as exc:
            if residual:
                raise WorkspaceDestroyError(
                    f"{exc}; the run also left state outside its declared output path: "
                    + ", ".join(residual)
                ) from exc
            raise
        self.finished = True
        if residual:
            raise ResidualStateError(
                "the run left state outside its declared output path: " + ", ".join(residual)
            )

    def residual_state(self) -> list[str]:
        """The paths the run left behind inside the workspace, if any.

        Links are compared by where they resolve, never by the bytes behind
        them: the target is not the run's state, and a link the run planted can
        point anywhere on the host.
        """
        if not self.started:
            return []
        try:
            actual = tree_digest(self.workdir)
        except ImageMismatch:
            return ["<unreadable>"]
        if actual == self.image.digest:
            return []
        # Name the paths that differ, so the report is actionable.
        changed: list[str] = []
        try:
            expected = (
                {p.relative_to(self.image.root).as_posix(): p for p in _walk(self.image.root)}
                if self.image.root.exists()
                else {}
            )
            for path in _walk(self.workdir):
                relative = path.relative_to(self.workdir).as_posix()
                original = expected.get(relative)
                if _is_reparse_point(path):
                    if (
                        original is None
                        or not _is_reparse_point(original)
                        or _link_target(path, self.workdir) != _link_target(original, self.image.root)
                    ):
                        changed.append(relative)
                    continue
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
                if not os.path.lexists(str(self.workdir / relative)):
                    changed.append(relative)
        except ImageMismatch:
            return ["<unreadable>"]
        if not changed:
            # The digests differ and nothing could be named: say so rather than
            # report a clean workspace the image does not describe.
            return ["<the workspace no longer matches the image>"]
        return sorted(set(changed))
