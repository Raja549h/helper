"""Group 5, item 5.6 -- the golden workspace may not reach outside itself.

The run environment's whole claim is that a run is *stateless*: it starts from
a hash-verified image, works in a materialised copy, and the copy is destroyed.
Three mechanisms broke that claim, each measured on this host before the tests
below were written:

* ``shutil.rmtree(path, ignore_errors=True)`` swallowed every failure to
  delete. With a handle open on a workspace file, ``finish()`` returned
  normally and the workspace was still on disk -- "destroyed" was a claim
  nothing checked.
* Whether ``shutil.rmtree`` follows a Windows junction depends on the CPython
  build (this build's ``_rmtree_islink`` unlinks mount points; older builds
  recursed through them). Destruction therefore does not go through the
  stdlib, and the tests below pin the outcome either way.
* ``Path.rglob("*")`` **descends into symlinked and junctioned directories**
  -- measured here: it listed the target's files through a junction -- so the
  tree digest hashed content outside the image, reported paths that are not in
  the workspace as if they were, and a read-only pass could push a mode change
  through a link. Reproducing a symlink with its raw target baked an absolute
  host path -- or a ``..`` walk -- into the run's own tree.

Junctions need no privilege on Windows, so none of this is hypothetical: an
agent that can write in its workspace can plant one.
"""

import os
import stat
from pathlib import Path

import pytest

from asl.runenv import (
    GoldenImage,
    ImageMismatch,
    PolicyDenied,
    ResidualStateError,
    RunEnvironment,
    WorkspaceDestroyError,
    WorkspaceEscape,
    tree_digest,
)
from asl.runenv.workspace import _make_writable


# ── link primitives, with honest skips ────────────────────────────────────


def can_make_symlinks(tmp_path) -> bool:
    """Whether this host lets us create a symlink at all (Windows needs
    Developer Mode or SeCreateSymbolicLinkPrivilege)."""
    target = tmp_path / "probe-target"
    target.mkdir()
    link = tmp_path / "probe-link"
    try:
        os.symlink(str(target), str(link))
    except (OSError, NotImplementedError):
        return False
    finally:
        _remove_quietly(link)
        _remove_quietly(target)
    return True


def can_make_junctions(tmp_path) -> bool:
    """Whether this platform has junctions and lets us create one."""
    if os.name != "nt":
        return False
    target = tmp_path / "probe-target"
    target.mkdir()
    link = tmp_path / "probe-link"
    try:
        make_junction(target, link)
    except Exception:
        return False
    finally:
        _remove_quietly(link)
        _remove_quietly(target)
    return True


def make_junction(target, link) -> None:
    """Create a Windows junction (a mount-point reparse point).

    ``is_symlink()`` is False for these, which is exactly how they slip past a
    check written for symlinks.
    """
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


def make_symlink(target, link) -> None:
    """Create a symlink with ``target`` stored exactly as given.

    An absolute target and a relative one (or a ``..`` walk) are both ways an
    image can point a workspace at the host.
    """
    try:
        os.symlink(str(target), str(link))
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"this host refuses symlink creation: {exc}")


def _remove_quietly(path) -> None:
    """Remove one path without following it. Test teardown only."""
    path = str(path)
    if not os.path.lexists(path):
        return
    try:
        os.unlink(path)
    except OSError:
        try:
            os.rmdir(path)
        except OSError:
            pass


def outside(tmp_path, name="keep.txt", content="do not touch me"):
    """A directory outside the workspace holding one file, plus that file."""
    victim = tmp_path / "outside"
    victim.mkdir()
    payload = victim / name
    payload.write_text(content, encoding="utf-8")
    return victim, payload


def image_with(tmp_path, files):
    """Build a golden image from a {relative path: content} mapping."""
    root = tmp_path / "image"
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return GoldenImage.build(root)


def env_for(tmp_path, image, **kwargs):
    kwargs.setdefault("workdir", tmp_path / "work")
    kwargs.setdefault("output_path", tmp_path / "out")
    return RunEnvironment(image=image, **kwargs)


# ── destruction must not reach through a link ─────────────────────────────


def test_destruction_does_not_delete_through_a_junction_the_run_planted(tmp_path):
    """THE blast radius. A run with write access to its workspace can plant a
    junction pointing at anything on the host; on Windows that needs no
    privilege.

    Two things are pinned here, and both were wrong before the fix. The
    workspace's own cleanup may only remove the link -- whether the stdlib's
    ``rmtree`` follows a mount point depends on the CPython build, so the
    environment does its own destruction. And the residual-state report named
    ``out/keep.txt``, a path that is not in the workspace at all, because the
    walk went through the junction: the operator was told the run leaked the
    host's files into its tree, and the link itself -- the actual leak -- was
    never named.
    """
    if not can_make_junctions(tmp_path):
        pytest.skip("no junctions on this platform; the symlink tests cover the same shape")
    image = image_with(tmp_path, {"README.md": "golden\n"})
    env = env_for(tmp_path, image)
    workdir = env.start()

    victim, payload = outside(tmp_path)
    _make_writable(Path(workdir))
    make_junction(victim, Path(workdir) / "out")

    with pytest.raises(ResidualStateError) as exc:
        env.finish()

    assert payload.exists(), "destroying the workspace deleted a file outside it"
    assert payload.read_text(encoding="utf-8") == "do not touch me"
    assert victim.exists(), "destroying the workspace deleted a directory outside it"
    # The report must name paths inside the workspace, not the target's
    # contents, which live elsewhere.
    assert "out" in str(exc.value)
    assert "out/keep.txt" not in str(exc.value)


def test_destruction_removes_a_symlink_and_leaves_its_target_alone(tmp_path):
    """A planted symlink is unlinked, never followed to its target."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    image = image_with(tmp_path, {"README.md": "golden\n"})
    env = env_for(tmp_path, image)
    workdir = env.start()

    victim, payload = outside(tmp_path)
    _make_writable(Path(workdir))
    make_symlink(payload, Path(workdir) / "escape")

    with pytest.raises(ResidualStateError):
        env.finish()

    assert payload.exists(), "the file the link pointed at was destroyed"
    assert not os.path.lexists(str(Path(workdir) / "escape"))


def test_a_locked_file_is_reported_instead_of_left_behind_silently(tmp_path):
    """``ignore_errors=True`` turned "could not destroy" into "destroyed".

    Measured before writing: with an open handle on ``README.md``, ``finish()``
    returned normally and the workspace was still on disk.
    """
    if os.name != "nt":
        pytest.skip("an open handle does not block unlink on POSIX")
    image = image_with(tmp_path, {"README.md": "golden\n"})
    env = env_for(tmp_path, image)
    workdir = env.start()

    handle = os.open(str(Path(workdir) / "README.md"), os.O_RDONLY)
    try:
        with pytest.raises(WorkspaceDestroyError) as exc:
            env.finish()
    finally:
        os.close(handle)

    assert "README.md" in str(exc.value)
    assert Path(workdir).exists(), "the error must not claim a destroy that did not happen"
    # Once the lock is gone the state is destroyable, and destroyable again.
    env.finish()
    assert not Path(workdir).exists()


def test_destruction_reports_every_path_it_could_not_remove(tmp_path, monkeypatch):
    """Portable version of the same promise: the failure is named, not eaten."""
    from asl.runenv import workspace as workspace_module

    image = image_with(tmp_path, {"README.md": "golden\n", "src/main.py": "print(1)\n"})
    env = env_for(tmp_path, image)
    workdir = env.start()

    real_unlink = os.unlink

    def locked(path, *args, **kwargs):
        if str(path).replace("\\", "/").endswith("src/main.py"):
            raise PermissionError(13, "in use")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(workspace_module.os, "unlink", locked)
    with pytest.raises(WorkspaceDestroyError) as exc:
        env.finish()
    monkeypatch.undo()

    assert "src/main.py" in str(exc.value)
    assert "README.md" not in str(exc.value), "a path that was removed must not be reported"


def test_materialise_refuses_a_stale_workspace_it_cannot_clear(tmp_path, monkeypatch):
    """A new run may not start on top of a directory it failed to clear."""
    from asl.runenv import workspace as workspace_module

    image = image_with(tmp_path, {"README.md": "golden\n"})
    destination = Path(tmp_path / "work")
    destination.mkdir(parents=True)
    leftover = destination / "from-previous-run.txt"
    leftover.write_text("secret from the last run", encoding="utf-8")

    def locked(path, *args, **kwargs):
        raise PermissionError(13, "in use")

    monkeypatch.setattr(workspace_module.os, "unlink", locked)
    with pytest.raises(WorkspaceDestroyError):
        image.materialize(destination)
    monkeypatch.undo()

    assert not (destination / "README.md").exists(), (
        "the image was copied into a workspace that still holds the previous run's files"
    )


def test_clearing_a_stale_destination_does_not_delete_through_a_junction(tmp_path):
    """Same blast radius at run *start*: clearing the destination may remove
    the junction, but never what the junction points at."""
    if not can_make_junctions(tmp_path):
        pytest.skip("no junctions on this platform")
    image = image_with(tmp_path, {"README.md": "golden\n"})
    destination = Path(tmp_path / "work")
    destination.mkdir(parents=True)
    victim, payload = outside(tmp_path)
    make_junction(victim, destination / "out")

    image.materialize(destination)

    assert payload.exists(), "clearing the destination destroyed files outside it"
    assert victim.exists()
    assert (destination / "README.md").read_text(encoding="utf-8") == "golden\n"
    assert not os.path.lexists(str(destination / "out")), "the stale link was left in the workspace"


# ── the image may not contain an escaping link ─────────────────────────────


def test_an_absolute_link_to_outside_the_image_refuses_the_start(tmp_path):
    """Reproducing the raw target put the host's path inside the workspace, so
    a write through it lands outside -- invisibly, because the workspace digest
    of the link itself is unchanged."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    root = tmp_path / "image"
    root.mkdir()
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    secret = tmp_path / "host-secret.txt"
    secret.write_text("the host's own file", encoding="utf-8")
    make_symlink(secret, root / "leak.txt")

    image = GoldenImage.build(root)
    env = env_for(tmp_path, image)

    with pytest.raises(PolicyDenied):
        env.start()
    assert secret.exists()
    assert not (Path(env.workdir) / "leak.txt").exists()
    assert not Path(env.workdir).exists(), "a refused run must not leave a workspace behind"


def test_a_dotdot_walk_out_of_the_image_refuses_the_start(tmp_path):
    """A relative target is not safe by itself: ``../../`` leaves the tree."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    root = tmp_path / "image"
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.py").write_text("print(1)\n", encoding="utf-8")
    secret = tmp_path / "host-secret.txt"
    secret.write_text("the host's own file", encoding="utf-8")
    make_symlink(os.path.join("..", "..", "host-secret.txt"), root / "src" / "up.txt")

    image = GoldenImage.build(root)
    with pytest.raises(PolicyDenied):
        env_for(tmp_path, image).start()
    assert secret.exists()


def test_a_junction_in_the_image_refuses_the_start(tmp_path):
    """Junctions are not symlinks, so a symlink-only check let this through --
    and materialise then copied the target's *contents* into the workspace."""
    if not can_make_junctions(tmp_path):
        pytest.skip("no junctions on this platform")
    root = tmp_path / "image"
    root.mkdir()
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    victim, payload = outside(tmp_path)
    make_junction(victim, root / "out")

    image = GoldenImage.build(root)
    env = env_for(tmp_path, image)
    with pytest.raises(PolicyDenied):
        env.start()
    assert payload.exists()
    assert not (Path(env.workdir) / "out" / "keep.txt").exists(), (
        "the tree outside the image was copied into the workspace"
    )


def test_a_dangling_absolute_link_that_escapes_refuses_the_start(tmp_path):
    """Not readable today is not a licence: the target still resolves outside,
    and the run could create the file it points at."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    root = tmp_path / "image"
    root.mkdir()
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    missing = tmp_path / "not-yet" / "created.txt"
    make_symlink(missing, root / "dangling.txt")

    image = GoldenImage.build(root)
    with pytest.raises(WorkspaceEscape):
        env_for(tmp_path, image).start()


# ── the digest must describe the tree, not the host behind its links ───────


def test_the_digest_does_not_hash_what_lives_behind_a_link(tmp_path):
    """``rglob`` descends into linked directories, so the "image" digest
    covered content outside the image: the hash verified the host, not the
    operator-approved tree."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    root = tmp_path / "image"
    root.mkdir()
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    payload = elsewhere / "data.bin"
    payload.write_text("one", encoding="utf-8")
    make_symlink(elsewhere, root / "linked")

    before = tree_digest(root)
    payload.write_text("two -- changed outside the image", encoding="utf-8")
    assert tree_digest(root) == before, "the digest changed for content outside the tree"


def test_the_digest_does_not_walk_a_junction(tmp_path):
    """Same for mount points, which ``is_symlink()`` never reports."""
    if not can_make_junctions(tmp_path):
        pytest.skip("no junctions on this platform")
    root = tmp_path / "image"
    root.mkdir()
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    payload = elsewhere / "data.bin"
    payload.write_text("one", encoding="utf-8")
    make_junction(elsewhere, root / "linked")

    before = tree_digest(root)
    payload.write_text("two -- changed outside the image", encoding="utf-8")
    assert tree_digest(root) == before


def test_an_unreadable_branch_is_refused_not_silently_dropped(tmp_path):
    """A digest that quietly skipped a branch it could not list would certify a
    tree it never read. ``Path.rglob`` swallows exactly that ``OSError``."""
    if os.name != "posix":
        pytest.skip(
            "NOT VERIFIED LOCALLY, needs CI/manual check: Windows does not deny a same-user "
            "directory listing through file modes, so the unreadable-branch case is POSIX-only."
        )
    root = tmp_path / "image"
    (root / "hidden").mkdir(parents=True)
    (root / "hidden" / "data.txt").write_text("x", encoding="utf-8")
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    os.chmod(root / "hidden", 0o000)
    try:
        with pytest.raises(ImageMismatch):
            GoldenImage.build(root)
    finally:
        os.chmod(root / "hidden", 0o700)


# ── what a legitimate workspace link must still do ─────────────────────────


def test_a_contained_relative_link_is_materialised_and_is_not_residual_state(tmp_path):
    """The fix must not break the honest case: an in-tree link survives, works,
    and does not trip the stateless-run report."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    root = tmp_path / "image"
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.py").write_text("print('hello')\n", encoding="utf-8")
    make_symlink(os.path.join("src", "main.py"), root / "copy.py")

    image = GoldenImage.build(root)
    env = env_for(tmp_path, image)
    workdir = env.start()

    copied = Path(workdir) / "copy.py"
    assert os.path.lexists(str(copied)), "the in-tree link was dropped"
    assert copied.read_text(encoding="utf-8") == "print('hello')\n"
    assert env.residual_state() == []
    env.finish()


def test_materialisation_does_not_inherit_an_absolute_host_path(tmp_path):
    """The workspace link is re-pointed at its tree-relative target, so the
    image's absolute location is never baked into -- or resolved through -- the
    run's own tree."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    root = tmp_path / "image"
    root.mkdir()
    real = root / "real.txt"
    real.write_text("golden payload\n", encoding="utf-8")
    make_symlink(real, root / "alias.txt")

    image = GoldenImage.build(root)
    env = env_for(tmp_path, image)
    workdir = env.start()

    target = os.readlink(str(Path(workdir) / "alias.txt"))
    assert not os.path.isabs(target), f"the workspace inherited an absolute link: {target}"
    assert str(root) not in target
    # It resolves inside the workspace, so the run cannot reach the image.
    env.finish()
    assert real.read_text(encoding="utf-8") == "golden payload\n"


def test_a_link_written_by_the_run_is_reported_even_if_its_target_is_untouched(tmp_path):
    """A run that adds an escaping link must be named: the workspace digest
    alone cannot see what it points at."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    image = image_with(tmp_path, {"README.md": "golden\n"})
    env = env_for(tmp_path, image)
    workdir = env.start()

    victim, payload = outside(tmp_path)
    _make_writable(Path(workdir))
    make_symlink(victim, Path(workdir) / "planted")

    residual = env.residual_state()
    assert "planted" in residual
    with pytest.raises(ResidualStateError):
        env.finish()
    assert payload.exists()


def test_a_dangling_link_inside_the_image_is_allowed(tmp_path):
    """A link whose target is missing but *inside* the tree is the image's own
    business -- refusing it would fail legitimate builds."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    root = tmp_path / "image"
    root.mkdir()
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    make_symlink(os.path.join("sub", "later.txt"), root / "early.txt")

    image = GoldenImage.build(root)
    env = env_for(tmp_path, image)
    workdir = env.start()
    assert os.path.lexists(str(Path(workdir) / "early.txt"))
    env.finish()


def test_no_mode_change_is_pushed_through_a_link(tmp_path):
    """``os.chmod`` follows the link, so marking the workspace read-only would
    have changed a file outside it -- and clearing it for deletion again."""
    if not can_make_symlinks(tmp_path):
        pytest.skip("this host refuses symlink creation (needs Developer Mode)")
    if os.name != "posix":
        pytest.skip(
            "NOT VERIFIED LOCALLY, needs CI/manual check: on Windows the read-only bit is "
            "advisory and chmod here does not reliably follow a link, so this assertion is "
            "only meaningful on POSIX."
        )
    root = tmp_path / "image"
    root.mkdir()
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    outside_file = tmp_path / "host.txt"
    outside_file.write_text("host content", encoding="utf-8")
    outside_file.chmod(0o644)
    before = stat.S_IMODE(outside_file.stat().st_mode)
    make_symlink(outside_file, root / "host.txt")

    image = GoldenImage.build(root)
    env = env_for(tmp_path, image)
    with pytest.raises(PolicyDenied):
        env.start()
    assert stat.S_IMODE(outside_file.stat().st_mode) == before


def test_an_empty_workspace_still_reports_a_destroy_failure(tmp_path, monkeypatch):
    """Even an empty tree must not be reported as destroyed when it was not."""
    from asl.runenv import workspace as workspace_module

    image = image_with(tmp_path, {"README.md": "golden\n"})
    env = env_for(tmp_path, image)
    workdir = env.start()

    real_rmdir = os.rmdir

    def locked(path, *args, **kwargs):
        if str(path).replace("\\", "/").endswith("work"):
            raise PermissionError(13, "busy")
        return real_rmdir(path, *args, **kwargs)

    monkeypatch.setattr(workspace_module.os, "rmdir", locked)
    with pytest.raises(WorkspaceDestroyError) as exc:
        env.finish()
    monkeypatch.undo()
    assert str(workdir).replace("\\", "/").split("/")[-1] in str(exc.value).replace("\\", "/")
