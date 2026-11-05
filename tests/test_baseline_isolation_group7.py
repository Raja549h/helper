"""Step 0.2: no two tests may share one behaviour baseline.

``Gateway.__init__`` always calls ``get_config()`` and, when the caller did not
inject a scorer, builds ``RiskScorer(str(config.baseline_db_path), ...)`` on it.
Through the whole of Group 6 that path was one file for the entire run, because
``tests/conftest.py`` sets ``ASL_STATE_DIR`` once per *session*. So every gateway
constructed by every test file trained and consulted the same table.

That is not hygiene, it is determinism, and it hung the suite.
``tests/test_sandbox_group5.py`` pushed agent ``"a"`` through a real gateway a
dozen times with tool ``exec``; ``tests/test_secret_access_hardening.py`` then
made its first call for agent ``"a"`` with tool ``test`` and scored 55 -- 40 for
"never used tool 'test' before" plus 15 for the ``exec`` -> ``test`` sequence --
which is ``REQUIRE_APPROVAL``. The call entered the approval poll and sat there
for ``approval_timeout_seconds`` (300) before failing. Same product, same
arguments, different answer depending on which file ran first.

The repair is at the shared point rather than at the 22 construction sites: a
per-test ``baseline_db_path``. The order-dependent class below is the proof;
the others fail if the binding is removed or if a file hard-codes a session-wide
baseline again.
"""

import ast
from pathlib import Path

import pytest

from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.policy.engine import PolicyEngine
from asl.risk.scorer import RiskScorer
from asl.state import get_state_dir

TESTS_DIR = Path(__file__).resolve().parent

#: enough history for the baseline to start judging at all -- it ignores an
#: agent until it has seen more than ten calls.
TRAINING_CALLS = 12


def build_gateway(tmp_path: Path, risk_scorer: RiskScorer | None = None) -> Gateway:
    """A gateway exactly the way the test files build one: engine and token
    authority injected, nothing said about risk. Where its baseline lands is the
    whole question this file asks."""
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir(exist_ok=True)
    return Gateway(
        policy_engine=PolicyEngine(policy_dir=policy_dir),
        token_authority=TokenAuthority(key=b"\x01" * 32),
        risk_scorer=risk_scorer,
    )


def baseline_file(gateway: Gateway) -> Path:
    return Path(gateway.risk_scorer.baseline.db_path)


def _call(tool: str, agent: str = "a") -> ToolCallRequest:
    return ToolCallRequest(tool_name=tool, arguments={"cmd": "6*7"}, agent_id=agent,
                           task_description="t")


def ast_name(node: ast.expr) -> str:
    """The identifier a call or attribute expression resolves to: ``fixture(...)``
    -> ``fixture``, ``config.baseline_db_path`` -> ``baseline_db_path``."""
    inner = node.func if isinstance(node, ast.Call) else node
    if isinstance(inner, ast.Name):
        return inner.id
    if isinstance(inner, ast.Attribute):
        return inner.attr
    return ""


class TestTheBindingExists:
    """Read conftest's own AST rather than importing it: the module body creates
    a session state directory and rewrites ``ASL_STATE_DIR`` as an import side
    effect, and a test must not do that to the run it is part of."""

    def _fixture_node(self):
        tree = ast.parse((TESTS_DIR / "conftest.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "isolate_behaviour_baseline":
                return node
        return None

    def test_conftest_defines_the_baseline_binding(self):
        node = self._fixture_node()
        assert node is not None, (
            "tests/conftest.py no longer defines isolate_behaviour_baseline: with "
            "it gone every Gateway() in the suite is back on one shared behaviour "
            "baseline, which is the defect that hung the Group 6 run"
        )
        bound = [
            decorator
            for decorator in node.decorator_list
            if isinstance(decorator, ast.Call)
            and ast_name(decorator.func) == "fixture"
        ]
        assert bound, "isolate_behaviour_baseline carries no @fixture decorator"
        keywords = {keyword.arg: keyword.value for keyword in bound[0].keywords}
        autouse = keywords.get("autouse")
        assert isinstance(autouse, ast.Constant) and autouse.value is True, (
            "isolate_behaviour_baseline is not autouse, so it isolates the tests "
            "that ask for it and none of the others"
        )
        # The body must rebind the one attribute Gateway() reads, not something
        # adjacent to it: an unused fixture is the same defect with better
        # manners. setattr names the attribute as a string, so accept either form.
        touches = any(
            (isinstance(child, ast.Attribute) and child.attr == "baseline_db_path")
            or (isinstance(child, ast.Constant) and child.value == "baseline_db_path")
            for child in ast.walk(node)
        )
        assert touches, (
            "isolate_behaviour_baseline does not touch config.baseline_db_path, "
            "which is the only path Gateway() uses to open a behaviour baseline"
        )
        # ... and it must rebind it to something per test. A fixture that points
        # every test at one fixed temp file isolates nothing.
        arguments = [argument.arg for argument in node.args.args]
        assert "tmp_path" in arguments, (
            "isolate_behaviour_baseline takes no tmp_path, so it cannot give each "
            "test a baseline of its own"
        )


class TestTheGatewayFollowsIt:
    def test_a_gateway_under_test_opens_its_baseline_outside_the_state_dir(self, tmp_path):
        gateway = build_gateway(tmp_path)
        path = baseline_file(gateway)
        assert path.parent != get_state_dir(), (
            f"this gateway trains {path}: the session-wide state directory, which "
            "every other test in the run trains too"
        )

    def test_an_injected_scorer_is_still_the_one_the_gateway_uses(self, tmp_path):
        """Group 6 pinned its scorers by hand; that convention keeps working."""
        scorer = RiskScorer(str(tmp_path / "pinned.db"), False, "http://127.0.0.1:1")
        gateway = build_gateway(tmp_path, risk_scorer=scorer)
        assert gateway.risk_scorer is scorer
        assert Path(gateway.risk_scorer.baseline.db_path) == tmp_path / "pinned.db"


class TestOneTestsTrafficIsNotAnotherTestsNormal:
    """Order-dependent on purpose: this file fixes the order.

    ``test_the_writer_trains_its_agent`` is what test_sandbox_group5.py did to
    the shared table. ``test_a_later_test_meets_the_agent_for_the_first_time``
    is what test_secret_access_hardening.py then hit: on a shared baseline the
    rows written above are visible here, the first call for a new tool scores 55,
    and the call is routed into the approval path instead of being evaluated.
    """

    #: what the writer's own gateway scored, kept for the second test to compare
    writer_view = None

    def test_the_writer_trains_its_agent(self, tmp_path):
        gateway = build_gateway(tmp_path)
        baseline = gateway.risk_scorer.baseline
        for _ in range(TRAINING_CALLS):
            baseline.register_success("a", "exec")

        assert baseline.evaluate("a", "exec")[0] == 0, "the training did not land"
        # The same gateway, on a tool it never saw: the anomaly is real here, and
        # it is 55 for the reason the Group 6 hang reported.
        score, reason = baseline.evaluate("a", "test")
        assert score == 55, f"expected the anomaly this file exists to reproduce, got {score}"
        assert "never used tool 'test'" in reason, reason
        TestOneTestsTrafficIsNotAnotherTestsNormal.writer_view = score

    def test_a_later_test_meets_the_agent_for_the_first_time(self, tmp_path):
        if TestOneTestsTrafficIsNotAnotherTestsNormal.writer_view is None:
            pytest.fail(
                "the writer test recorded nothing, so this test would pass for the "
                "wrong reason"
            )
        gateway = build_gateway(tmp_path)
        score, reason = gateway.risk_scorer.baseline.evaluate("a", "test")
        assert score == 0, (
            f"another test's traffic made this call look anomalous ({score}): the "
            "gateway opened a baseline it shares with a test that already ran"
        )
        assert reason == "Normal behavior baseline.", reason
        # ... and the gateway's own verdict does not route the call into the
        # approval poll, which is where the shared baseline put the suite to sleep.
        total, _reasons = gateway.risk_scorer.evaluate(_call("test"))
        assert total < 31, f"a first call for a fresh gateway reached the approval path: {total}"


class TestNoFileHardCodesASessionWideBaseline:
    """Static: the repair must not be quietly undone file by file."""

    #: a scorer/path expression that resolves to the session-wide state dir
    SESSION_SOURCES = {"get_state_dir", "_state"}

    def _offenders(self):
        offenders = []
        for file in sorted(TESTS_DIR.glob("test_*.py")):
            tree = ast.parse(file.read_text(encoding="utf-8"), filename=str(file))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                    continue
                if node.func.id not in {"Gateway", "RiskScorer"}:
                    continue
                for keyword in node.keywords:
                    if keyword.arg not in {"risk_scorer", "baseline_db"}:
                        continue
                    if self._names_shared_source(keyword.value):
                        offenders.append(
                            f"{file.name}:{node.lineno} {node.func.id}({keyword.arg}=...)"
                        )
        return offenders

    def _names_shared_source(self, node: ast.expr) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and ast_name(sub) in self.SESSION_SOURCES:
                return True
            if isinstance(sub, ast.Attribute) and sub.attr == "baseline_db_path":
                return True
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                if "ASL_STATE_DIR" in sub.value:
                    return True
        return False

    def test_no_test_hands_a_gateway_the_session_wide_baseline(self):
        offenders = self._offenders()
        assert not offenders, (
            "these sites pass a baseline out of the session state directory, which "
            "is the defect this file exists to keep out: " + ", ".join(offenders)
        )
