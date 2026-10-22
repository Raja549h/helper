"""The stateless run environment: hash-verified golden workspace, destroyed
after the run, and no persistent state outside the declared output path.

Guards the P2.5b stateless-run invariant (see docs/invariants.md).
"""

import os
from pathlib import Path

import pytest

from asl.runenv import (
    GoldenImage,
    ImageMismatch,
    PolicyDenied,
    ResidualStateError,
    RunEnvironment,
    tree_digest,
)


def build_image(tmp_path) -> GoldenImage:
    root = tmp_path / "image"
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.py").write_text("print('hello')\n", encoding="utf-8")
    (root / "README.md").write_text("golden\n", encoding="utf-8")
    return GoldenImage.build(root)


def make_env(tmp_path, image, **kwargs):
    kwargs.setdefault("output_path", tmp_path / "out")
    kwargs.setdefault("workdir", tmp_path / "work")
    return RunEnvironment(image=image, **kwargs)


# ── the digest ────────────────────────────────────────────────────────────


def test_the_digest_is_deterministic(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a").write_text("x", encoding="utf-8")
    assert tree_digest(root) == tree_digest(root)


def test_the_digest_changes_when_a_file_changes(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "a"
    target.write_text("x", encoding="utf-8")
    before = tree_digest(root)
    target.write_text("y", encoding="utf-8")
    assert tree_digest(root) != before


def test_the_digest_changes_when_a_file_is_added(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    before = tree_digest(root)
    (root / "new").write_text("z", encoding="utf-8")
    assert tree_digest(root) != before


def test_an_empty_tree_has_a_digest(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    assert tree_digest(root) == tree_digest(root)


# ── start ─────────────────────────────────────────────────────────────────


def test_a_run_starts_from_the_golden_image(tmp_path):
    image = build_image(tmp_path)
    env = make_env(tmp_path, image)
    workdir = env.start()
    assert (workdir / "src" / "main.py").exists()
    assert (workdir / "README.md").read_text(encoding="utf-8") == "golden\n"


def test_a_hash_mismatch_refuses_the_start(tmp_path):
    image = build_image(tmp_path)
    # Tamper with the image after it was built.
    (image.root / "README.md").write_text("tampered\n", encoding="utf-8")
    env = make_env(tmp_path, image)
    with pytest.raises(ImageMismatch):
        env.start()


def test_a_tampered_image_is_detected(tmp_path):
    image = build_image(tmp_path)
    (image.root / "src" / "main.py").write_text("print('evil')\n", encoding="utf-8")
    with pytest.raises(ImageMismatch):
        image.verify()


def test_a_missing_image_is_detected(tmp_path):
    image = build_image(tmp_path)
    (image.root / "README.md").unlink()
    with pytest.raises(ImageMismatch):
        image.verify()


# ── finish ────────────────────────────────────────────────────────────────


def test_the_workspace_is_destroyed_after_the_run(tmp_path):
    image = build_image(tmp_path)
    env = make_env(tmp_path, image)
    workdir = env.start()
    env.finish()
    assert not workdir.exists()


def test_a_clean_run_leaves_no_residual_state(tmp_path):
    image = build_image(tmp_path)
    env = make_env(tmp_path, image)
    env.start()
    env.finish()  # must not raise


def test_a_run_that_wrote_into_the_workspace_is_reported(tmp_path):
    image = build_image(tmp_path)
    env = make_env(tmp_path, image)
    workdir = env.start()
    (workdir / "sneaky.txt").write_text("persisted", encoding="utf-8")
    with pytest.raises(ResidualStateError) as exc:
        env.finish()
    assert "sneaky.txt" in str(exc.value)
    # The workspace is destroyed even when the run misbehaved.
    assert not workdir.exists()


def test_a_run_that_modified_a_file_is_reported(tmp_path):
    image = build_image(tmp_path)
    env = make_env(tmp_path, image)
    workdir = env.start()
    target = workdir / "README.md"
    os.chmod(target, 0o600)
    target.write_text("changed\n", encoding="utf-8")
    with pytest.raises(ResidualStateError):
        env.finish()


def test_finishing_a_run_that_never_started_is_an_error(tmp_path):
    image = build_image(tmp_path)
    env = make_env(tmp_path, image)
    with pytest.raises(ResidualStateError):
        env.finish()


# ── cross-run contamination ───────────────────────────────────────────────


def test_a_second_run_does_not_see_the_first_runs_files(tmp_path):
    image = build_image(tmp_path)
    first = make_env(tmp_path, image, workdir=tmp_path / "work1")
    workdir1 = first.start()
    (workdir1 / "leaked.txt").write_text("secret", encoding="utf-8")
    # The first run is caught and its workspace destroyed.
    with pytest.raises(ResidualStateError):
        first.finish()

    second = make_env(tmp_path, image, workdir=tmp_path / "work2")
    workdir2 = second.start()
    assert not (workdir2 / "leaked.txt").exists()
    second.finish()


def test_a_second_run_starts_from_the_image_not_the_previous_workspace(tmp_path):
    image = build_image(tmp_path)
    first = make_env(tmp_path, image, workdir=tmp_path / "work1")
    workdir1 = first.start()
    (workdir1 / "extra.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ResidualStateError):
        first.finish()
    second = make_env(tmp_path, image, workdir=tmp_path / "work2")
    workdir2 = second.start()
    assert sorted(p.name for p in workdir2.iterdir()) == ["README.md", "src"]


# ── model weight paths ────────────────────────────────────────────────────


def test_model_weights_are_denied_when_the_backend_cannot_protect_them(tmp_path):
    image = build_image(tmp_path)
    weights = tmp_path / "weights"
    weights.mkdir()
    (weights / "model.bin").write_text("w", encoding="utf-8")
    env = make_env(tmp_path, image, model_weight_paths=(weights,),
                   backend_supports_readonly_weights=False)
    with pytest.raises(PolicyDenied) as exc:
        env.start()
    assert "read-only" in str(exc.value)


def test_model_weights_are_allowed_when_the_backend_supports_them(tmp_path):
    image = build_image(tmp_path)
    weights = tmp_path / "weights"
    weights.mkdir()
    (weights / "model.bin").write_text("w", encoding="utf-8")
    env = make_env(tmp_path, image, model_weight_paths=(weights,),
                   backend_supports_readonly_weights=True)
    env.start()
    env.finish()


def test_a_missing_weight_path_is_denied(tmp_path):
    image = build_image(tmp_path)
    env = make_env(tmp_path, image,
                   model_weight_paths=(tmp_path / "missing",),
                   backend_supports_readonly_weights=True)
    with pytest.raises(PolicyDenied):
        env.start()


def test_the_output_path_is_outside_the_workspace(tmp_path):
    """The declared output path is where a run *may* persist things."""
    image = build_image(tmp_path)
    out = tmp_path / "out"
    env = make_env(tmp_path, image, output_path=out)
    env.start()
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text("{}", encoding="utf-8")
    env.finish()  # writing to the output path is not contamination
    assert (out / "result.json").exists()
