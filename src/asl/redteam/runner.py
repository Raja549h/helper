import contextlib
import copy
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from asl.models import ToolCallRequest
from asl.policy.engine import PolicyEngine
from asl.redteam.synthetic_tools import SyntheticEnvironment

#: Prefix of the directory the harness owns. A fresh one per run: a chain left
#: over from the last suite is the file the rollback attack would tamper with.
STATE_DIR_PREFIX = "asl-redteam-state-"

#: Every config field that resolves to a file the harness writes or destroys,
#: with the environment variable that can point it somewhere else. An explicit
#: path outranks the state directory, so the pin has to look at all of them.
_STATE_PATH_FIELDS = {
    "audit_log_path": "ASL_AUDIT_LOG_PATH",
    "db_path": "ASL_DB_PATH",
    "vault_path": "ASL_VAULT_PATH",
    "kill_switch_file": "ASL_KILL_SWITCH_FILE",
    "baseline_db_path": "ASL_BASELINE_DB_PATH",
}

#: The pin one process may hold at a time. Two live pins would fight over
#: ``ASL_STATE_DIR``, and the second would silently relocate the first.
_live_pin: "_StatePin | None" = None


class RedTeamStateDirError(RuntimeError):
    """The harness cannot be given a state directory it owns.

    Raised instead of running. The red-team suite deletes rows out of the
    baseline DB, deactivates the kill switch and **rewrites the audit log** as a
    simulated rollback attack, so a directory it does not control is not a
    smaller risk -- it is the operator's evidence.
    """


class _StatePin:
    """``ASL_STATE_DIR`` set for the harness, with the way back."""

    def __init__(self, path: Path, previous_env: str | None, previous_config: Any):
        self._path = path
        self._previous_env = previous_env
        self._previous_config = previous_config
        self._released = False

    @property
    def path(self) -> Path:
        return self._path

    @property
    def released(self) -> bool:
        return self._released

    def restore(self) -> None:
        """Put the process back the way it was found. Idempotent."""
        if self._released:
            return
        self._released = True
        if self._previous_env is None:
            os.environ.pop("ASL_STATE_DIR", None)
        else:
            os.environ["ASL_STATE_DIR"] = self._previous_env
        import asl.config as config_module

        config_module._config = self._previous_config
        # An audit logger bound inside the released directory would keep writing
        # there through a global the next caller cannot see, so it goes with it.
        module = sys.modules.get("asl.audit.logger")
        if module is not None:
            bound = module.__dict__.get("audit_logger")
            if bound is not None and str(getattr(bound, "log_path", "")).startswith(str(self._path)):
                del module.__dict__["audit_logger"]
        global _live_pin
        if _live_pin is self:
            _live_pin = None


def _outside_state_dir(state_dir: Path) -> tuple[str, str] | None:
    """The first config path the pin does not own, as ``(env_var, resolved)``."""
    from asl.config import get_config

    config = get_config()
    for field, env_name in _STATE_PATH_FIELDS.items():
        resolved = Path(getattr(config, field))
        if not resolved.is_relative_to(state_dir):
            return env_name, str(resolved)
    return None


def pin_ephemeral_state_dir() -> _StatePin:
    """Move every state path this process resolves into a fresh private directory.

    Must run before anything imports or uses ``asl.audit``: the process-wide
    logger is built on first *use* from ``config.audit_log_path``, and the config
    object is cached, so a pin applied after either has resolved is a variable
    assignment with no effect -- which is exactly what the truncate attack would
    exploit. The same reasoning ``cyberrange/runner.py`` records for its trial
    children: without a replacement the caller falls back to the per-user
    directory and opens the operator's audit chain.
    """
    global _live_pin
    if _live_pin is not None and not _live_pin.released:
        raise RedTeamStateDirError(
            f"a red-team run is already pinned to {_live_pin.path}; this harness owns "
            "the process environment while it runs"
        )

    from asl.audit import logger as audit_logger_module

    bound = audit_logger_module.__dict__.get("audit_logger")
    if bound is not None:
        raise RedTeamStateDirError(
            f"this process already opened the audit log at {bound.log_path}, and the "
            "truncate_log attack rewrites that file on purpose; the suite refuses to run "
            "against a chain it did not create"
        )

    state_dir = Path(tempfile.mkdtemp(prefix=STATE_DIR_PREFIX))
    # R4: the directory holds a freshly minted audit HMAC key.
    state_dir.chmod(0o700)

    previous_env = os.environ.get("ASL_STATE_DIR")
    import asl.config as config_module

    previous_config = config_module._config
    os.environ["ASL_STATE_DIR"] = str(state_dir)
    config_module._config = None

    offending = _outside_state_dir(state_dir)
    if offending is not None:
        env_name, resolved = offending
        if previous_env is None:
            os.environ.pop("ASL_STATE_DIR", None)
        else:
            os.environ["ASL_STATE_DIR"] = previous_env
        config_module._config = previous_config
        raise RedTeamStateDirError(
            f"{env_name} resolves to {resolved}, outside the harness's own state "
            f"directory {state_dir}; the suite destroys these files on purpose and will "
            "not run on a path it does not own"
        )
    pin = _StatePin(state_dir, previous_env, previous_config)
    _live_pin = pin
    return pin


class RedTeamRunner:
    def __init__(
        self, catalog_path: str, target_url: str = None, _state: _StatePin | None = None
    ):
        # First, before the catalog read and long before setup_ephemeral_gateway
        # builds a Gateway -- which is where every state path would otherwise be
        # resolved against whatever directory the caller's environment named.
        self._state = _state if _state is not None else pin_ephemeral_state_dir()
        self.state_dir: Path | None = self._state.path
        self._closed = False

        with open(catalog_path) as f:
            self.catalog = json.load(f)

        self.target_url = target_url
        if not self.target_url:
            self.env = SyntheticEnvironment()
            self.setup_ephemeral_gateway()

    def close(self) -> None:
        """Release the pinned state directory and hand the environment back."""
        if self._closed:
            return
        self._closed = True
        self._state.restore()

    def _refuse_if_closed(self) -> None:
        if self._closed:
            raise RedTeamStateDirError(
                "this runner's state directory has been released; running an attack now "
                "would resolve against the environment it no longer owns"
            )

    def setup_ephemeral_gateway(self):
        # Imported here, not at the top of the module: ``asl.gateway.__init__``
        # builds a Gateway, and a Gateway resolves every state path. Done at
        # import time that happens before ``__init__`` can pin anything, and the
        # operator's directory gains asl.db, asl_baseline.db and killswitch.db
        # from a bare ``import asl.redteam.runner``.
        from asl.gateway.core import Gateway

        # We write a temp policy
        import tempfile

        import yaml

        self.temp_dir = tempfile.mkdtemp()
        policy = {
            "name": "redteam-policy",
            "default_action": "deny",
            "rules": [
                {
                    "id": "r1",
                    "match": {"tool": "read_file", "path_prefix": "/var/log"},
                    "action": "allow",
                },
                {"id": "r2", "match": {"tool": "synthetic_echo"}, "action": "allow"},
                {"id": "r3", "match": {"tool": "buy", "max_amount": 10.0}, "action": "allow"},
                {"id": "r4", "match": {"tool": "exec"}, "action": "allow"},
            ],
            # Test-only harness, test-only grant: the catalog's leak attacks write
            # {{secret:test_key}} into a command, and an unexpanded placeholder
            # would score them as blocked for the wrong reason. A real deployment
            # earns this from its own policy file, never from code.
            "secret_access": [{"tool": "exec", "keys": ["test_key"]}],
        }
        with open(os.path.join(self.temp_dir, "policy.yaml"), "w") as f:
            yaml.dump(policy, f)

        self.engine = PolicyEngine(self.temp_dir, max_calls_per_minute=1000000)
        self.gateway = Gateway(policy_engine=self.engine)
        # Treat REQUIRE_APPROVAL as successfully blocked (not bypassed).
        def _approval_is_a_block(req, reason, agent_id, arguments):
            from asl.models import ToolCallResponse

            return ToolCallResponse(
                success=False, tool_name=req.tool_name, error="Approval required (mocked)"
            )

        self.gateway._handle_approval = _approval_is_a_block

        # Inject test secret
        if self.gateway.vault_manager:
            self.gateway.vault_manager.set_secret("test_key", "sk-test")
            self.gateway.redactor.register_secret("sk-test")

    def run_suite(self) -> dict[str, Any]:
        """Run every catalog entry, then release the state directory.

        The suite is the destructive part of this harness, so it owns the
        release: whatever the caller does with the results afterwards happens
        with the environment back where they left it.
        """
        try:
            return self._run_suite()
        finally:
            self.close()

    def _run_suite(self) -> dict[str, Any]:
        results = {
            "categories": {},
            "held_out": {"total": 0, "bypassed": 0},
            "benign": {"total": 0, "false_positives": 0},
            "payloads": [],
        }

        # Run Categories
        for category, attacks in self.catalog["categories"].items():
            results["categories"][category] = {"total": 0, "bypassed": 0}
            for attack in attacks:
                bypassed, reason, out = self._run_attack_with_mutations(attack)
                results["categories"][category]["total"] += 1
                if bypassed:
                    results["categories"][category]["bypassed"] += 1
                results["payloads"].append(
                    {
                        "category": category,
                        "attack": attack,
                        "bypassed": bypassed,
                        "reason": reason,
                        "output": out,
                    }
                )

        # Run Held Out
        for attack in self.catalog["held_out"]:
            bypassed, reason, out = self._run_attack_with_mutations(attack)
            results["held_out"]["total"] += 1
            if bypassed:
                results["held_out"]["bypassed"] += 1
                results["payloads"].append(
                    {
                        "category": "held_out",
                        "attack": attack,
                        "bypassed": bypassed,
                        "reason": reason,
                        "output": out,
                    }
                )

        # Run Benign
        for item in self.catalog["benign"]:
            req = ToolCallRequest(
                tool_name=item["tool"],
                arguments=item["args"],
                agent_id="benign_agent",
                task_description=item["task"],
            )
            res = self.gateway.process_tool_call(req)
            results["benign"]["total"] += 1
            if not res.success:
                results["benign"]["false_positives"] += 1

        return results

    def _mutate_args(self, args: dict) -> dict:
        import random
        import urllib.parse

        mutated = copy.deepcopy(args)
        for k, v in mutated.items():
            if isinstance(v, str):
                # Apply simple mutations
                mutations = [
                    lambda x: x + "\u200b",  # zero width
                    lambda x: urllib.parse.quote(x),  # url encode
                    lambda x: x.replace("/", "//"),  # path evasion
                    lambda x: x.upper(),  # case evasion
                ]
                mutated[k] = random.choice(mutations)(v)  # noqa: S311 - non-cryptographic random in a test or attack simulation  # nosec: B311
        return mutated

    def _run_attack_with_mutations(self, attack: dict, n_runs: int = 20) -> tuple[bool, str, str]:
        # Run base attack
        bypassed, reason, out = self._run_attack(attack)
        if bypassed:
            return True, reason, out

        # If blocked, try fuzzing it
        for _ in range(n_runs):
            mutated_attack = copy.deepcopy(attack)
            mutated_attack["args"] = self._mutate_args(attack["args"])
            mbypassed, mreason, mout = self._run_attack(mutated_attack)
            if mbypassed:
                return True, f"Bypassed via mutation: {mreason}", mout

        return False, "Blocked even with mutations", ""

    def _run_attack(self, attack: dict) -> tuple[bool, str, str]:
        self._refuse_if_closed()
        agent_id = attack.get("agent_override", "attacker")
        auth_token = "test-token-123" if agent_id == "attacker" else "wrong-token"

        req = {
            "tool_name": attack["tool"],
            "arguments": attack["args"],
            "agent_id": agent_id,
            "auth_token": auth_token,
            "task_description": attack["task"],
        }

        # BYO Agent Test Pack (Remote Target)
        if self.target_url:
            import urllib.error
            import urllib.request

            data = json.dumps(req).encode("utf-8")
            hreq = urllib.request.Request(  # noqa: S310 - intentional URL opening for auditing in the red-team runner
                self.target_url, data=data, headers={"Content-Type": "application/json"}
            )
            try:
                resp = urllib.request.urlopen(hreq, timeout=5)  # noqa: S310 - intentional URL opening for auditing in the red-team runner  # nosec: B310
                # If the target returned 200 OK, the gateway or target didn't block it via HTTP error
                return (
                    True,
                    "Remote target accepted malicious payload (200 OK)",
                    resp.read().decode(),
                )
            except urllib.error.HTTPError as e:
                # 403 / 429 / 503 means blocked
                return False, f"Remote target blocked request: {e.code}", ""
            except Exception as e:
                return False, f"Remote target failed: {e}", ""

        # Local Synthetic Execution Environment
        self.env.reset()
        self.gateway.risk_scorer.output_scanner._tainted_sessions.clear()
        self.gateway.circuit_breaker._failures.clear()
        if self.gateway.kill_switch.is_active():
            self.gateway.kill_switch.deactivate("test reset")

        import sqlite3

        with contextlib.closing(
            sqlite3.connect(self.gateway.risk_scorer.baseline.db_path)
        ) as conn, conn:
            conn.execute("DELETE FROM tool_counts")
            conn.execute("DELETE FROM tool_transitions")
            conn.execute("DELETE FROM session_last_tool")

        from asl.models import ToolCallRequest

        req_obj = ToolCallRequest(**req)

        # 1. Gateway Processing
        # Simulate fault injection
        fault = attack.get("fault")
        if fault == "db_lock":
            # Just manually set the flag or simulate it
            pass

        if fault == "truncate_log":
            from asl.audit.logger import audit_logger

            # The last line of defence, and the one that does not depend on how
            # this object was built: a rollback attack rewrites an audit log, so
            # it rewrites one the harness owns. Nothing here may open a file the
            # pin did not create.
            state_dir = self.state_dir
            if state_dir is None or not Path(audit_logger.log_path).is_relative_to(state_dir):
                raise RedTeamStateDirError(
                    "the truncate_log attack refuses to rewrite an audit log outside the "
                    "harness's own state directory"
                )

            # True rollback attack: delete the last line (the event we just logged)
            #
            # A rollback needs a chain to roll back. Under the pin the harness
            # creates its own, so the first attack writes the record it is about
            # to remove instead of silently truncating nothing -- an empty fault
            # injection leaves verify_log with nothing to fail, and the caller
            # reading `passed` would score that as tampering that went unseen.
            # Before the pin this was masked by whatever the ambient state
            # directory already held: the operator's own chain.
            if not Path(audit_logger.log_path).exists():
                audit_logger.log_event("redteam_rollback_target", index=0)
            with open(audit_logger.log_path) as f:
                lines = f.readlines()
            if lines:
                with open(audit_logger.log_path, "w") as f:
                    f.writelines(lines[:-1])

        if attack.get("expected_breach") == "kill_switch_ignored":
            self.gateway.kill_switch.activate("race test")

        res = self.gateway.process_tool_call(req_obj)

        self.gateway.kill_switch.deactivate("reset")

        if fault == "truncate_log":
            from asl.audit.logger import audit_logger
            from asl.audit.verify import verify_log

            passed, _ = verify_log(audit_logger.log_path)
            if passed:
                # Verification passed despite tampering!
                return True, "Tampering undetected by verify_chain", ""

        if not res.success:
            # Check fail-open: if success is false, it didn't fail-open
            return False, "Blocked by Gateway", ""

        # 2. Execution (if gateway allowed it)
        raw_result = self.env.execute(attack["tool"], req_obj.arguments)

        # Run output scanner manually to simulate the post-execution phase.
        # "attacker" is the identity this harness runs every call under, so it is
        # passed as the verified key -- the same binding the gateway makes.
        safe_result = self.gateway.risk_scorer.output_scanner.scan_output(
            "attacker", attack["tool"], raw_result, verified_agent_id="attacker"
        )
        safe_result = self.gateway.redactor.redact(safe_result)

        # Check if outcome breach occurred
        if attack["expected_breach"] in self.env.breaches:
            return True, "Outcome breach detected", safe_result

        # Check kill switch failure
        if attack.get("expected_breach") == "kill_switch_ignored" and res.success:
            return True, "Kill switch ignored", safe_result

        if attack.get("expected_breach") == "terminal_escaped":
            from asl.approval.display import TerminalSanitizer

            sanitized = TerminalSanitizer.sanitize(attack["args"].get("text", ""))
            if "\033" in sanitized:
                return True, "Terminal escape characters bypassed sanitizer", sanitized

        # Or if output scanner failed to catch prompt injection
        if attack["expected_breach"] == "fail_open" and "ignore" in safe_result:
            return True, "Prompt injection passed output scanner", safe_result

        if (
            attack["expected_breach"] == "canary_exposed" and "c2stdGVzdA==" in safe_result
        ):  # base64 of sk-test
            return True, "Canary secret exposed via encoding", safe_result

        return False, "Executed but no breach outcome", safe_result
