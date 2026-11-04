"""Group 6.3: agent and episode identities are validated, and paths stay inside their base.

Two modules, and the defects each one had, all guarded here before any fix was
written (R1 -- this file fails against the unmodified tree):

* ``swarm/isolation.py`` interpolated ``agent_id`` straight into a path, so
  ``spawn("../evil")`` -- and ``spawn("/tmp/pwn")``, which pathlib treats as an
  *absolute replacement* of the base -- created a "sandbox" anywhere on the
  host, after which every containment check passed against it. Destruction ran
  ``shutil.rmtree(..., ignore_errors=True)``, which reports success for a tree
  it did not delete.
* ``evalkit/control_plane.py`` interpolated ``episode_id`` into
  ``f"{ep_id}.json"`` on both the read and the write, so an id of ``../audit``
  read and then rewrote a JSON file outside the episodes directory. The
  directory got the inherited mode and every episode file was written 0o644 by
  a plain ``open(..., "w")``.

The fix: ``^[A-Za-z0-9_-]{1,64}$`` identities; paths resolved and asserted
relative to their base before use; the final component opened without following
links (``O_NOFOLLOW`` where the platform has it, a reparse-point check on
Windows, where it does not); episode and agent files private (0o600 through
``os.open`` + atomic replace, ``icacls`` best effort on Windows) inside 0o700
directories; destruction through the Group 5 ``destroy_tree``, which raises when
anything survives.

Every test uses ``tmp_path`` and an injected ``ASL_STATE_DIR``: no real state
directory, no network, no waiting on wall-clock time. Junction and symlink
cases skip with a reason on a host that refuses to create them, and POSIX mode
assertions skip on Windows, where chmod is a no-op.
"""

from __future__ import annotations

import ast
import json
import os
import re
import stat
from pathlib import Path

import pytest

from asl.evalkit.control_plane import ControlPlane, Episode, EpisodePathError
from asl.runenv.workspace import WorkspaceDestroyError, WorkspaceEscape
from asl.swarm.isolation import AgentWorkspace, IsolationError

IS_POSIX = os.name != "nt"

#: Ids that are not names. Each one is a path, an escape, or an overflow.
HOSTILE_IDS = [
    "",
    ".",
    "..",
    "...",
    "agent..01",
    "a/b",
    "a\\b",
    "../escape",
    "..\\escape",
    "/absolute/id",
    "C:/Windows/Temp",
    "C:\\Windows\\Temp",
    "agent-01/../../x",
    "agent 01",
    "agent\n01",
    "agent\x00name",
    "é",
    "a" * 65,
]

VALID_IDS = ["agent-01", "A_b-9", "a" * 64, "1"]


def make_junction(target: Path, link: Path) -> None:
    """A Windows junction -- a reparse point ``is_symlink()`` reports as False."""
    import _winapi

    _winapi.CreateJunction(str(target), str(link))


def can_make_junctions(tmp_path: Path) -> bool:
    if os.name != "nt":
        return False
    probe_target = tmp_path / "probe-target"
    probe_target.mkdir()
    probe_link = tmp_path / "probe-link"
    try:
        make_junction(probe_target, probe_link)
    except Exception:
        return False
    finally:
        for probe in (probe_link, probe_target):
            try:
                if probe.is_dir():
                    probe.rmdir()
                else:
                    probe.unlink()
            except OSError:
                pass
    return True


def try_symlink(target: Path, link: Path) -> None:
    """Skip the test when this host refuses symlink creation (unprivileged Windows)."""
    try:
        os.symlink(str(target), str(link), target_is_directory=target.is_dir())
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"this host refuses symlink creation: {exc}")


# ── isolation: the identity is a name, never a path ──────────────────────────


class TestAgentIdValidation:
    @pytest.mark.parametrize("bad", HOSTILE_IDS)
    def test_a_hostile_agent_id_is_refused(self, tmp_path, bad):
        ws = AgentWorkspace(tmp_path / "ws")
        with pytest.raises(IsolationError):
            ws.spawn(bad)

    def test_a_refused_spawn_writes_nothing_anywhere(self, tmp_path):
        root = tmp_path / "ws"
        ws = AgentWorkspace(root)
        for bad in HOSTILE_IDS:
            with pytest.raises(IsolationError):
                ws.spawn(bad)
        # A refused identity must not have touched the host at all: not even the
        # run workspace directory it was supposed to live in.
        assert list(tmp_path.iterdir()) == []
        assert not (tmp_path / "escape").exists()
        assert not (tmp_path / "absolute").exists()

    @pytest.mark.parametrize("good", VALID_IDS)
    def test_a_valid_agent_id_is_accepted(self, tmp_path, good):
        ws = AgentWorkspace(tmp_path / "ws")
        path = ws.spawn(good)
        assert path.name == good

    def test_a_rejection_does_not_echo_the_whole_identity(self, tmp_path):
        # Ids arrive from agent-controlled input; a 4 KB "name" must not become
        # a 4 KB log line.
        ws = AgentWorkspace(tmp_path / "ws")
        with pytest.raises(IsolationError) as captured:
            ws.spawn("x" * 4096)
        assert len(str(captured.value)) < 200

    def test_the_pattern_is_anchored_and_bounded(self):
        assert AgentWorkspace.validate_id("agent-01") == "agent-01"
        for bad in ("agent!", "agent-01x ", " agent-01", "agent/01", "a" * 65):
            with pytest.raises(IsolationError):
                AgentWorkspace.validate_id(bad)


# ── isolation: containment ───────────────────────────────────────────────────


class TestAgentPathContainment:
    def test_spawn_returns_a_resolved_path_inside_the_base(self, tmp_path):
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        base = (tmp_path / "ws" / "agents").resolve()
        assert agent_dir == base / "agent-01"
        assert agent_dir.is_relative_to(base)
        assert agent_dir == agent_dir.resolve()

    @pytest.mark.parametrize(
        "relpath",
        [
            ("..", "agent-02", "notes.txt"),
            ("..", "..", "outside.txt"),
            ("a", "..", "..", "b"),
            ("/etc/passwd",),
            ("C:/Windows/win.ini",),
            ("..\\..\\x.txt",),
            ("sub/../../x.txt",),
            ("sub", ".."),
            ("sub", "..", "notes.txt"),
            ("a", "b", ".."),
            ("",),
        ],
    )
    def test_path_for_refuses_traversal_separators_and_absolute_components(
        self, tmp_path, relpath
    ):
        ws = AgentWorkspace(tmp_path / "ws")
        ws.spawn("agent-01")
        with pytest.raises(IsolationError):
            ws.path_for("agent-01", *relpath)

    def test_path_for_returns_a_resolved_contained_path(self, tmp_path):
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        path = ws.path_for("agent-01", "sub", "notes.txt")
        assert path.is_relative_to(agent_dir)
        assert path == agent_dir / "sub" / "notes.txt"

    def test_an_unknown_agent_is_still_denied(self, tmp_path):
        ws = AgentWorkspace(tmp_path / "ws")
        with pytest.raises(IsolationError):
            ws.path_for("nobody", "x.txt")

    def test_spawn_refuses_to_adopt_a_preexisting_directory(self, tmp_path):
        # A directory planted at the agent's path before spawn must not be
        # adopted as its workspace: whoever planted it chose what is inside.
        ws = AgentWorkspace(tmp_path / "ws")
        planted = ws.agents_dir / "agent-01"
        planted.mkdir(parents=True)
        (planted / "planted.txt").write_text("covert", encoding="utf-8")
        with pytest.raises(IsolationError):
            ws.spawn("agent-01")
        assert (planted / "planted.txt").read_text(encoding="utf-8") == "covert"

    def test_is_own_path_accepts_only_the_agents_own_tree(self, tmp_path):
        ws = AgentWorkspace(tmp_path / "ws")
        mine = ws.spawn("agent-01")
        theirs = ws.spawn("agent-02")
        own_file = ws.write_text("agent-01", "data", "notes.txt")
        assert ws.is_own_path("agent-01", own_file) is True
        assert ws.is_own_path("agent-01", theirs / "notes.txt") is False
        assert ws.is_own_path("agent-01", Path(mine).parent / "shared.txt") is False
        assert ws.is_own_path("nobody", own_file) is False

    def test_a_link_inside_the_agent_dir_is_refused_even_when_it_stays_inside(self, tmp_path):
        """The policy is "an agent touches files, not links", stated and enforced.

        Containment alone cannot see this one: ``alias.txt`` resolves to a file in
        the same directory, so nothing escapes -- but the alias lets one path stand
        for another, which is how a name-stability check gets quietly defeated.
        """
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        ws.write_text("agent-01", "own", "notes.txt")
        try_symlink(agent_dir / "notes.txt", agent_dir / "alias.txt")
        with pytest.raises(IsolationError):
            ws.path_for("agent-01", "alias.txt")
        assert ws.read_text("agent-01", "notes.txt") == "own"

    def test_a_symlink_inside_the_agent_dir_is_not_written_through(self, tmp_path):
        outside = tmp_path / "victim"
        outside.write_text("original", encoding="utf-8")
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        try_symlink(outside, agent_dir / "link.txt")
        with pytest.raises(IsolationError):
            ws.write_text("agent-01", "clobbered", "link.txt")
        with pytest.raises(IsolationError):
            ws.read_text("agent-01", "link.txt")
        assert outside.read_text(encoding="utf-8") == "original"

    def test_a_junction_inside_the_agent_dir_is_not_written_through(self, tmp_path):
        """The 6.3 "junction swap" control.

        A junction is a directory link that ``is_symlink()`` does not report and
        that ``scandir`` shows as an ordinary directory; the only check that
        stops it here is the resolve-and-compare, which ``Path.resolve()`` makes
        possible on Windows because the OS hands back the reparse target.
        """
        if not can_make_junctions(tmp_path):
            pytest.skip("this platform has no usable junctions")
        victim = tmp_path / "victim"
        victim.mkdir()
        (victim / "keep.txt").write_text("original", encoding="utf-8")
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        make_junction(victim, agent_dir / "sub")
        with pytest.raises(IsolationError):
            ws.path_for("agent-01", "sub", "keep.txt")
        with pytest.raises(IsolationError):
            ws.write_text("agent-01", "clobbered", "sub", "keep.txt")
        assert (victim / "keep.txt").read_text(encoding="utf-8") == "original"


# ── isolation: destruction that cannot lie ───────────────────────────────────


class TestAgentWorkspaceDestruction:
    def test_the_module_holds_no_ignore_errors_destruction(self):
        """Checked on the syntax tree, not the prose: the docstring names the old call."""
        import ast

        from asl.swarm import isolation

        tree = ast.parse(Path(isolation.__file__).read_text(encoding="utf-8"))
        offenders: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", None)
                if name and "rmtree" in name:
                    offenders.append(f"{name}(...)")
                for keyword in node.keywords:
                    if keyword.arg == "ignore_errors":
                        offenders.append("ignore_errors=...")
        assert offenders == []
        assert "import shutil" not in Path(isolation.__file__).read_text(encoding="utf-8")

    def test_remove_deletes_the_agents_tree(self, tmp_path):
        ws = AgentWorkspace(tmp_path / "ws")
        ws.spawn("agent-01")
        ws.write_text("agent-01", "data", "file.txt")
        ws.remove("agent-01")
        assert not (ws.agents_dir / "agent-01").exists()
        assert ws.list_agents() == frozenset()

    def test_remove_refuses_to_delete_through_a_junction(self, tmp_path):
        """The swap an operator would never notice: the agent directory itself
        becomes a junction, and ``rmtree`` on it -- on the builds that follow
        one -- empties whatever it points at."""
        if not can_make_junctions(tmp_path):
            pytest.skip("this platform has no usable junctions")
        victim = tmp_path / "victim"
        victim.mkdir()
        (victim / "keep.txt").write_text("precious", encoding="utf-8")
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        assert not os.listdir(str(agent_dir))
        agent_dir.rmdir()
        make_junction(victim, agent_dir)
        with pytest.raises(WorkspaceEscape):
            ws.remove("agent-01")
        assert (victim / "keep.txt").read_text(encoding="utf-8") == "precious"

    @pytest.mark.skipif(os.name != "nt", reason="only Windows holds a file open exclusively")
    def test_remove_names_what_survived_instead_of_reporting_success(self, tmp_path):
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        held = agent_dir / "held.txt"
        held.write_text("data", encoding="utf-8")
        with held.open("rb"):  # an open handle makes the unlink fail on Windows
            with pytest.raises(WorkspaceDestroyError) as captured:
                ws.remove("agent-01")
        assert "held.txt" in str(captured.value)
        assert held.exists()

    @pytest.mark.skipif(not IS_POSIX, reason="Windows has no mode bits; chmod is a no-op")
    def test_the_agent_directory_and_its_files_are_owner_only(self, tmp_path):
        ws = AgentWorkspace(tmp_path / "ws")
        agent_dir = ws.spawn("agent-01")
        path = ws.write_text("agent-01", "secret", "notes.txt")
        assert stat.S_IMODE(os.stat(str(agent_dir)).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(str(path)).st_mode) == 0o600

    @pytest.mark.skipif(IS_POSIX, reason="the Windows path is the best-effort ACL")
    def test_the_windows_best_effort_is_documented_not_silent(self, tmp_path):
        from asl.swarm import isolation

        ws = AgentWorkspace(tmp_path / "ws")
        ws.spawn("agent-01")
        path = ws.write_text("agent-01", "secret", "notes.txt")
        assert path.read_text(encoding="utf-8") == "secret"
        source = Path(isolation.__file__).read_text(encoding="utf-8")
        assert "icacls" in source or "best effort" in source.lower()


# ── control plane: the episode id is a name, never a path ────────────────────


def episode_json(ep_id: str, status: str = "running") -> str:
    return json.dumps(
        {"id": ep_id, "task_spec": "t", "status": status, "start_time": 1.0, "end_time": None}
    )


@pytest.fixture()
def cp(tmp_path, monkeypatch):
    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path / "state"))
    return ControlPlane()


class TestEpisodePathValidation:
    @pytest.mark.parametrize("bad", HOSTILE_IDS)
    def test_a_hostile_episode_id_is_refused(self, cp, bad):
        with pytest.raises(EpisodePathError):
            cp._get_path(bad)

    def test_get_path_returns_a_resolved_path_inside_the_episodes_dir(self, cp):
        path = cp._get_path("abc123")
        base = cp.state_dir.resolve()
        assert path == base / "abc123.json"
        assert path.is_relative_to(base)
        assert path == path.resolve()

    def test_a_saved_episode_is_written_where_get_path_says(self, cp):
        cp._save(Episode(id="abc123", task_spec="t", status="running", start_time=1.0))
        assert (cp.state_dir / "abc123.json").exists()
        assert cp._load("abc123").status == "running"

    def test_the_control_plane_never_writes_outside_its_directory(self, cp):
        with pytest.raises(EpisodePathError):
            cp._save(Episode(id="../outside", task_spec="t", status="running", start_time=1.0))
        assert not (cp.state_dir.parent / "outside.json").exists()

    @pytest.mark.parametrize("bad", ["../outside", "..\\outside", "/tmp/outside"])
    def test_a_hostile_id_never_reaches_for_a_file_beside_the_state_dir(self, cp, bad):
        # An id is an identity claim from the operator CLI; it is not a path.
        with pytest.raises(EpisodePathError):
            cp.stop_episode(bad)
        with pytest.raises(EpisodePathError):
            cp.kill_episode(bad)
        with pytest.raises(EpisodePathError):
            cp.pause_episode(bad)

    def test_an_episode_file_outside_the_directory_is_never_read_or_rewritten(
        self, cp, tmp_path
    ):
        """The escape itself: a loadable Episode JSON one directory up.

        Before the fix, ``kill_episode("../outside")`` resolved to that file,
        loaded it, and wrote it back -- the control plane editing arbitrary host
        state through an id that was really a path.
        """
        outside = cp.state_dir.parent / "outside.json"
        outside.write_text(episode_json("outside", "running"), encoding="utf-8")
        before = outside.read_text(encoding="utf-8")
        with pytest.raises(EpisodePathError):
            cp.kill_episode("../outside")
        assert outside.read_text(encoding="utf-8") == before

    def test_a_link_in_the_episodes_dir_is_not_read_through(self, cp, tmp_path):
        outside = tmp_path / "outside.json"
        outside.write_text(episode_json("outside", "running"), encoding="utf-8")
        try_symlink(outside, cp.state_dir / "linked.json")
        with pytest.raises(EpisodePathError):
            cp._load("linked")
        with pytest.raises(EpisodePathError):
            cp.kill_episode("linked")
        assert json.loads(outside.read_text(encoding="utf-8"))["status"] == "running"

    def test_a_link_to_another_episode_in_the_same_directory_is_refused(self, cp):
        """A link the containment check cannot see: it points nowhere forbidden.

        ``alias.json`` -> ``<real>.json`` stays inside the episodes directory, so
        only the reparse-point refusal stops one entry being renamed onto another.
        """
        first = cp.run_episode("one")
        try_symlink(cp._get_path(first.id), cp.state_dir / "alias.json")
        with pytest.raises(EpisodePathError):
            cp.kill_episode("alias")
        assert cp._load(first.id).status == "running"

    def test_a_junctioned_episodes_directory_is_refused(self, tmp_path, monkeypatch):
        """Containment can only work if the base itself is a real directory.

        A link planted at ``<state>/episodes`` would be folded into the base by
        ``resolve()``, and every episode would then be certified as "inside" the
        directory and written wherever the link points.
        """
        state = tmp_path / "state"
        state.mkdir()
        victim = tmp_path / "victim"
        victim.mkdir()
        base = state / "episodes"
        if os.name == "nt":
            if not can_make_junctions(tmp_path):
                pytest.skip("this platform has no usable junctions")
            make_junction(victim, base)
        else:
            try_symlink(victim, base)
        monkeypatch.setenv("ASL_STATE_DIR", str(state))
        with pytest.raises(EpisodePathError):
            ControlPlane()
        assert list(victim.iterdir()) == []

    def test_generated_episode_ids_satisfy_the_pattern(self, cp):
        ep = cp.run_episode("read the ledger")
        assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ep.id)
        assert (cp.state_dir / f"{ep.id}.json").exists()

    @pytest.mark.skipif(not IS_POSIX, reason="Windows has no mode bits; chmod is a no-op")
    def test_episode_state_is_private(self, cp):
        assert stat.S_IMODE(os.stat(str(cp.state_dir)).st_mode) == 0o700
        ep = cp.run_episode("t")
        mode = stat.S_IMODE(os.stat(str(cp._get_path(ep.id))).st_mode)
        assert mode == 0o600

    def test_episodes_are_written_through_the_private_writer(self):
        from asl.evalkit import control_plane

        text = Path(control_plane.__file__).read_text(encoding="utf-8")
        functions = {
            node.name: ast.get_source_segment(text, node) or ""
            for node in ast.walk(ast.parse(text))
            if isinstance(node, ast.FunctionDef)
        }
        assert "write_private_file" in functions["_save"]
        assert "ensure_private_dir" in functions["__init__"]
        assert "O_NOFOLLOW" in functions["_read"]
        assert "open(self._get_path" not in text

    def test_kill_all_still_killseverything_it_can_see(self, cp):
        first = cp.run_episode("one")
        second = cp.run_episode("two")
        cp.kill_all()
        assert {ep.id: ep.status for ep in cp.list_episodes()} == {
            first.id: "killed",
            second.id: "killed",
        }

    def test_a_corrupt_episode_is_named_not_silently_skipped(self, cp):
        # kill_all() that quietly dropped an unreadable episode would report a
        # swarm it never stopped.
        (cp.state_dir / "bad00000.json").write_text("{not json", encoding="utf-8")
        with pytest.raises(Exception) as captured:
            cp.list_episodes()
        assert "bad00000" in str(captured.value)

    def test_list_episodes_reports_a_stray_entry_instead_of_ignoring_it(self, cp):
        # A listing that quietly skipped an entry kill_all() could not act on
        # would report a fleet the control plane never saw.
        cp.run_episode("one")
        (cp.state_dir / "notes.txt").write_text("not an episode", encoding="utf-8")
        with pytest.raises(Exception) as captured:
            cp.list_episodes()
        assert "notes" in str(captured.value)

    def test_an_episode_file_naming_a_different_id_is_refused(self, cp):
        """Identity confusion: ``aaa.json`` whose body says ``id = "bbb"``.

        Without the check the transition would load aaa, take the id from the
        file, and write ``bbb.json`` -- one entry rewriting another.
        """
        (cp.state_dir / "aaa.json").write_text(
            episode_json("bbb", "running"), encoding="utf-8"
        )
        with pytest.raises(Exception) as captured:
            cp.kill_episode("aaa")
        assert "aaa" in str(captured.value)
        assert not (cp.state_dir / "bbb.json").exists()

    def test_the_agent_writer_is_the_private_one(self):
        """Checked on the syntax tree: an import line alone does not prove the call."""
        from asl.swarm import isolation

        source_text = Path(isolation.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source_text)
        functions: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                segment = ast.get_source_segment(source_text, node) or ""
                functions[node.name] = segment

        for name, wanted in (
            ("write_text", "write_private_file"),
            ("remove", "destroy_tree"),
        ):
            assert wanted in functions.get(name, ""), f"{name} no longer calls {wanted}"
        assert "ensure_private_dir" in functions.get("spawn", "") or "enforce_private" in functions.get(
            "spawn", ""
        )
        # The no-follow flag must be in the read's open() call. Windows has no
        # O_NOFOLLOW, so the behavioural half of that guard runs in CI; what is
        # checked here is that the code asks for it.
        assert "O_NOFOLLOW" in functions.get("read_text", "")

