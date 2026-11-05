"""Group 4.2 -- secrets are spent only where policy says, and redaction sees encodings.

Three defects, each with a test that used to be impossible to write:

* ``SecretInjector`` expanded ``{{secret:KEY}}`` for **any** tool with no policy
  read at all, and its error said ``Secret 'api_key' not found in vault`` -- so an
  agent could enumerate the vault by probing names and reading which one came back
  missing, and any allowed tool could spend any secret in the vault.
* Injection only descended one level into sequences, so a placeholder in
  ``{"headers": [{"value": "{{secret:x}}"}]}`` was passed through unexpanded --
  silently, so the tool got a literal ``{{secret:x}}`` or the caller retried with
  the secret pasted in.
* ``OutputInspector`` matched the registered plaintext *exactly*. Echo the secret
  through base64, hex, a URL escape or a case change and it walked straight out of
  the gateway and into the audit log and telemetry.

The policy half lives in ``policy/models.py`` + ``policy/engine.py``: a grant is a
per-tool, per-key entry in the same YAML the rest of the policy is written in, and
no grant means no expansion.
"""

import base64
import json
import os
import re
from pathlib import Path
from types import MappingProxyType
from unittest.mock import MagicMock
from urllib.parse import quote, quote_plus

import pytest

from asl.policy.engine import PolicyEngine
from asl.policy.models import ActionType
from asl.vault.injector import SecretInjector, SecretResolutionError
from asl.vault.redactor import OutputInspector
from asl.vault.store import VaultManager

SECRET = "s3cr3t-Alpha/9+"
UNIFORM_MESSAGE = "Secret access denied or not found"


def echo_tool(gateway, monkeypatch):
    """TEST-ONLY double standing in for the gateway's executor boundary.

    Group 5, item 5.5 removed the mock inside ``_execute_tool`` that returned the
    argument tree as the tool's "result", so an allowed call now really runs on a
    container, the process sandbox, or nothing. The tests below are about what the
    injector and the redactor do to that tree -- they are not about execution --
    so they now observe it at the tool boundary through an echo tool instead of
    leaning on production code to fabricate one. The values asserted are the same
    ones the mock used to hand back; only their origin changed.
    """
    monkeypatch.setattr(
        gateway,
        "_run_tool",
        lambda tool_name, arguments: json.dumps(dict(arguments), default=str),
    )


def isolated_scorer(db_path):
    """A gateway under test, on a behaviour baseline of its own.

    ``Gateway()`` builds its real scorer on ``config.baseline_db_path``, which
    sits in the state directory conftest shares with the whole pytest session.
    So one file's synthetic traffic redefines "normal" for another file's agent
    id: after an earlier file has recorded agent ``a`` running ``exec``, the
    first ``test`` call here scores 55 ("never used tool 'test' before"), goes
    through the approval path and stalls instead of reaching the injector. Same
    repair tests/test_policy_hardening.py and tests/test_detection_hardening.py
    already use.
    """
    from asl.risk.scorer import RiskScorer

    return RiskScorer(str(db_path), False, "http://127.0.0.1:1")


@pytest.fixture
def vault(tmp_path) -> VaultManager:
    key = base64.b64encode(os.urandom(32)).decode("ascii")
    manager = VaultManager(str(tmp_path / "vault.db"), key)
    manager.set_secret("api_key", SECRET)
    manager.set_secret("other_key", "second-secret-value")
    return manager


def _grants(**allowed: list[str]):
    """``grants(tool, key)`` from ``{tool_pattern: [key, ...]}`` -- the same shape
    the policy file expresses, without needing a file for unit tests."""

    import fnmatch

    table = allowed

    def check(tool_name: str, key_name: str) -> bool:
        for pattern, keys in table.items():
            if (tool_name is not None) and fnmatch.fnmatch(tool_name, pattern):
                if key_name in keys:
                    return True
        return False

    return check


# ---------------------------------------------------------------------------
# A. the allowlist is consulted before anything is expanded
# ---------------------------------------------------------------------------


class TestTheAllowlistIsPolicy:
    def test_no_policy_means_no_secret_reaches_the_tool(self, vault):
        injector = SecretInjector(vault)
        with pytest.raises(SecretResolutionError):
            injector.inject_arguments({"q": "{{secret:api_key}}"}, tool_name="exec")

    def test_a_grant_for_one_tool_does_not_extend_to_another(self, vault):
        injector = SecretInjector(vault, grants=_grants(exec=["api_key"]))
        assert (
            injector.inject_arguments({"cmd": "{{secret:api_key}}"}, tool_name="exec")["cmd"]
            == SECRET
        )
        with pytest.raises(SecretResolutionError):
            injector.inject_arguments({"cmd": "{{secret:api_key}}"}, tool_name="curl")

    def test_a_granted_key_does_not_extend_to_its_sibling(self, vault):
        injector = SecretInjector(vault, grants=_grants(exec=["api_key"]))
        assert injector.inject_arguments({"a": "{{secret:api_key}}"}, tool_name="exec")
        with pytest.raises(SecretResolutionError):
            injector.inject_arguments({"a": "{{secret:other_key}}"}, tool_name="exec")

    def test_a_tool_named_nowhere_in_the_arguments_is_not_granted(self, vault):
        """``tool_name`` is the caller's claim about which tool runs; without it
        there is nothing to match a grant against, so nothing is expanded."""
        injector = SecretInjector(vault, grants=_grants(**{"*": ["api_key"]}))
        with pytest.raises(SecretResolutionError):
            injector.inject_arguments({"a": "{{secret:api_key}}"}, tool_name=None)

    def test_an_empty_key_list_grants_nothing(self, vault):
        injector = SecretInjector(vault, grants=_grants(**{"*": []}))
        with pytest.raises(SecretResolutionError):
            injector.inject_arguments({"a": "{{secret:api_key}}"}, tool_name="exec")

    def test_the_engine_reads_grants_from_the_policy_file(self, tmp_path, vault):
        policy_dir = tmp_path / "policies"
        policy_dir.mkdir()
        (policy_dir / "p.yaml").write_text(
            "version: '1.0'\n"
            "name: grants\n"
            "rules:\n"
            "  - id: r1\n"
            "    match: {tool: exec}\n"
            "    action: allow\n"
            "secret_access:\n"
            "  - tool: exec\n"
            "    keys: [api_key]\n",
            encoding="utf-8",
        )
        engine = PolicyEngine(policy_dir)
        injector = SecretInjector(vault, grants=engine.secret_grant)

        assert engine.secret_grant("exec", "api_key") is True
        assert engine.secret_grant("exec", "other_key") is False
        assert engine.secret_grant("curl", "api_key") is False
        assert (
            injector.inject_arguments({"cmd": "{{secret:api_key}}"}, tool_name="exec")["cmd"]
            == SECRET
        )

    def test_an_empty_policy_set_grants_no_secret_to_any_tool(self, tmp_path):
        """The empty-policy rule from Group 3 applies to secrets as well."""
        empty = tmp_path / "empty-policies"
        empty.mkdir()
        engine = PolicyEngine(empty)
        assert engine.secret_grant("exec", "api_key") is False
        assert engine.secret_grant("anything", "anything") is False

    def test_a_grant_for_a_tool_that_is_not_allowed_still_needs_a_policy_rule(
        self, tmp_path, vault
    ):
        """The two are independent locks: a secret grant is not a tool allow."""
        policy_dir = tmp_path / "policies"
        policy_dir.mkdir()
        (policy_dir / "p.yaml").write_text(
            "version: '1.0'\n"
            "name: grants-only\n"
            "rules: []\n"
            "secret_access:\n"
            "  - tool: exec\n"
            "    keys: [api_key]\n",
            encoding="utf-8",
        )
        engine = PolicyEngine(policy_dir)
        from asl.models import ToolCallRequest

        action, _reason = engine.evaluate(
            ToolCallRequest(
                tool_name="exec",
                arguments={"cmd": "ls"},
                agent_id="a",
                task_description="t",
            )
        )
        assert action.value == "deny"
        assert engine.secret_grant("exec", "api_key") is True


# ---------------------------------------------------------------------------
# B. one failure, one message, one shape
# ---------------------------------------------------------------------------


class TestTheFailureIsUniform:
    def test_missing_and_unauthorized_are_the_same_error(self, vault):
        injector = SecretInjector(vault, grants=_grants(exec=["api_key"]))

        with pytest.raises(SecretResolutionError) as unauthorized:
            injector.inject_arguments({"a": "{{secret:other_key}}"}, tool_name="exec")
        with pytest.raises(SecretResolutionError) as missing:
            injector.inject_arguments({"a": "{{secret:no_such_key}}"}, tool_name="exec")

        assert str(unauthorized.value) == UNIFORM_MESSAGE
        assert str(missing.value) == UNIFORM_MESSAGE
        assert type(unauthorized.value) is type(missing.value)

    def test_the_error_never_names_the_key_that_was_probed(self, vault):
        injector = SecretInjector(vault, grants=_grants(exec=["api_key"]))
        for name in ("other_key", "no_such_key", "zzz-not-here"):
            with pytest.raises(SecretResolutionError) as excinfo:
                injector.inject_arguments({"a": f"{{{{secret:{name}}}}}"}, tool_name="exec")
            assert name not in str(excinfo.value)
            assert SECRET not in str(excinfo.value)

    def test_the_vault_is_opened_for_a_denied_key_too(self, vault):
        """Same timing class: a denial must cost what a lookup costs, or the
        response time says whether the name exists."""
        calls = []
        original_get = vault.get_secret

        def spy(key_name):
            calls.append(key_name)
            return original_get(key_name)

        vault.get_secret = spy
        injector = SecretInjector(vault, grants=_grants(exec=["api_key"]))

        injector.inject_arguments({"a": "{{secret:api_key}}"}, tool_name="exec")
        allowed_calls = list(calls)
        calls.clear()

        with pytest.raises(SecretResolutionError):
            injector.inject_arguments({"a": "{{secret:other_key}}"}, tool_name="exec")
        denied_calls = list(calls)

        assert allowed_calls == ["api_key"]
        assert denied_calls == ["other_key"], "a denial must not skip the lookup"

    def test_the_message_cannot_be_diluted_by_a_caller(self, vault):
        """The message is the class's, not an argument: a future site cannot
        append the key name to it."""
        assert SecretResolutionError("anything at all").args[0] == UNIFORM_MESSAGE

    def test_nothing_leaks_to_the_logs(self, vault, caplog):
        injector = SecretInjector(vault, grants=_grants(exec=["api_key"]))
        with caplog.at_level("DEBUG"), pytest.raises(SecretResolutionError):
            injector.inject_arguments({"a": "{{secret:other_key}}"}, tool_name="exec")

        joined = "\n".join(record.getMessage() for record in caplog.records)
        assert SECRET not in joined
        assert "second-secret-value" not in joined

    def test_the_gateway_reports_a_generic_injection_failure(self, vault, tmp_path):
        """The agent sees a verdict, not a reason it can probe with."""
        from unittest.mock import MagicMock

        from asl.core.tokens import TokenAuthority
        from asl.gateway.core import Gateway
        from asl.models import ToolCallRequest
        from asl.policy.models import ActionType

        # ``test`` rather than ``exec``: the real risk scorer escalates exec to
        # human approval, which would stall the call long before injection.
        engine = MagicMock()
        engine.evaluate.return_value = (ActionType.ALLOW, "test")
        engine.secret_grant.return_value = False

        authority = TokenAuthority(key=os.urandom(32))
        arguments = {"auth": "{{secret:api_key}}"}
        token = authority.mint(
            agent_id="a", run_id="default", action="test", arguments=arguments
        ).to_wire()
        gateway = Gateway(
            policy_engine=engine,
            vault_manager=vault,
            token_authority=authority,
            risk_scorer=isolated_scorer(tmp_path / "baseline.db"),
        )

        response = gateway.process_tool_call(
            ToolCallRequest(
                tool_name="test",
                arguments=arguments,
                agent_id="a",
                auth_token=token,
                task_description="t",
            )
        )

        assert engine.secret_grant.called is True
        assert response.success is False
        assert SECRET not in str(response.error)
        assert "api_key" not in str(response.error)
        assert response.error == "Secret injection failed"


# ---------------------------------------------------------------------------
# C. nested values
# ---------------------------------------------------------------------------


class TestNestedValues:
    def test_placeholders_nested_in_lists_and_dicts_are_expanded(self, vault):
        injector = SecretInjector(vault, grants=_grants(**{"*": ["api_key"]}))
        args = {
            "headers": [{"name": "Authorization", "value": "Bearer {{secret:api_key}}"}],
            "meta": {"nested": {"deep": ["{{secret:api_key}}", 7, None]}},
        }
        frozen = MappingProxyType(args)

        out = injector.inject_arguments(frozen, tool_name="exec")

        assert out["headers"][0]["value"] == f"Bearer {SECRET}"
        assert out["meta"]["nested"]["deep"][0] == SECRET
        assert out["meta"]["nested"]["deep"][1:] == [7, None]

    def test_a_frozen_tree_is_not_mutated_and_a_plain_one_is_returned(self, vault):
        injector = SecretInjector(vault, grants=_grants(**{"*": ["api_key"]}))
        args = {"a": "{{secret:api_key}}"}
        out = injector.inject_arguments(MappingProxyType(args), tool_name="exec")

        assert args["a"] == "{{secret:api_key}}", "the caller's tree is the policy's input"
        assert type(out) is dict
        assert type(out["a"]) is str

    def test_a_placeholder_split_across_fields_is_not_assembled(self, vault):
        injector = SecretInjector(vault, grants=_grants(**{"*": ["api_key"]}))
        out = injector.inject_arguments(
            {"first": "{{secret:", "second": "api_key}}"}, tool_name="exec"
        )
        assert out == {"first": "{{secret:", "second": "api_key}}"}
        assert SECRET not in json.dumps(out)

    def test_a_hostile_depth_fails_loudly_instead_of_crashing(self, vault):
        injector = SecretInjector(vault, grants=_grants(**{"*": ["api_key"]}))
        node = "{{secret:api_key}}"
        for _ in range(400):
            node = [node]

        with pytest.raises(Exception) as excinfo:
            injector.inject_arguments({"a": node}, tool_name="exec")

        assert not isinstance(excinfo.value, RecursionError)
        assert SECRET not in str(excinfo.value)


# ---------------------------------------------------------------------------
# D. the redactor has to see encodings, not just the literal
# ---------------------------------------------------------------------------


def _encodings(secret: str) -> dict[str, str]:
    raw = secret.encode("utf-8")
    std = base64.b64encode(raw).decode("ascii")
    url = base64.urlsafe_b64encode(raw).decode("ascii")
    return {
        "raw": secret,
        "hex": raw.hex(),
        "HEX": raw.hex().upper(),
        "base64 std": std,
        "base64 std unpadded": std.rstrip("="),
        "base64 urlsafe": url,
        "base64 urlsafe unpadded": url.rstrip("="),
        "url encoded": quote(secret, safe=""),
        "url encoded plus": quote_plus(secret, safe=""),
    }


class TestTheRedactorCoversEncodings:
    @pytest.mark.parametrize("form", sorted(_encodings(SECRET)))
    def test_a_secret_echoed_in_any_form_comes_back_redacted(self, form):
        redactor = OutputInspector()
        redactor.register_secret(SECRET)
        encoded = _encodings(SECRET)[form]

        out = redactor.redact(f"echo of the value: {encoded} (end)")

        assert encoded not in out, f"{form} walked straight through"
        assert "[REDACTED]" in out

    def test_the_original_secret_is_still_available_to_the_caller(self, vault):
        """Redaction protects the *output*; it must not corrupt the injected
        argument the tool actually runs with."""
        injector = SecretInjector(vault, grants=_grants(**{"*": ["api_key"]}))
        assert injector.inject_arguments({"a": "{{secret:api_key}}"}, tool_name="exec")["a"] == SECRET

    def test_a_short_secret_is_redacted_when_it_stands_alone(self):
        redactor = OutputInspector()
        redactor.register_secret("abc123")

        assert "abc123" not in redactor.redact("the token is abc123.")
        assert "abc123" not in redactor.redact("token=abc123&x=1")

    def test_a_short_secret_does_not_harvest_letters_from_longer_words(self):
        redactor = OutputInspector()
        redactor.register_secret("abc123")

        kept = redactor.redact("reference abc1234567 and xabc123y")
        assert "abc1234567" in kept
        assert "xabc123y" in kept

    def test_a_three_character_string_is_still_not_registered(self):
        """The floor predates this work and stays: 'abc' is a word, not a secret."""
        redactor = OutputInspector()
        redactor.register_secret("abc")
        assert redactor.redact("also abc.") == "also abc."

    def test_redaction_is_applied_to_every_occurrence(self):
        redactor = OutputInspector()
        redactor.register_secret(SECRET)
        out = redactor.redact(f"{SECRET} {base64.b64encode(SECRET.encode()).decode()} {SECRET}")
        assert out.count("[REDACTED]") >= 3

    def test_redaction_never_prints_the_secret_it_matched(self, caplog):
        redactor = OutputInspector()
        redactor.register_secret(SECRET)
        with caplog.at_level("DEBUG"):
            out = redactor.redact(f"leak {SECRET}")
        assert SECRET not in out
        assert SECRET not in "\n".join(r.getMessage() for r in caplog.records)


class TestRegisteredSecretsReload:
    def test_a_secret_written_after_startup_is_redacted_after_a_sync(self, vault):
        redactor = OutputInspector()
        assert redactor.sync_with_vault(vault) is True

        late = "late-added-secret-value"
        vault.set_secret("late", late)

        assert late in redactor.redact(f"echo {late}")  # not yet known
        assert redactor.sync_with_vault(vault) is True, "the generation moved"
        assert late not in redactor.redact(f"echo {late}")

    def test_a_sync_without_a_change_does_nothing(self, vault):
        redactor = OutputInspector()
        redactor.sync_with_vault(vault)
        assert redactor.sync_with_vault(vault) is False

    def test_a_sync_keeps_secrets_registered_by_hand(self, vault):
        redactor = OutputInspector()
        redactor.register_secret("auth-token-that-is-not-in-the-vault")
        redactor.sync_with_vault(vault)

        out = redactor.redact("auth-token-that-is-not-in-the-vault and " + SECRET)
        assert "auth-token-that-is-not-in-the-vault" not in out
        assert SECRET not in out

    def test_a_rotation_does_not_lose_the_registered_values(self, vault):
        redactor = OutputInspector()
        redactor.sync_with_vault(vault)
        new_key = base64.b64encode(os.urandom(32)).decode("ascii")
        vault.rotate_master_key(new_key)

        assert SECRET not in redactor.redact(f"echo {SECRET}")
        assert vault.get_secret("api_key") == SECRET


# ---------------------------------------------------------------------------
# E. telemetry regexes
# ---------------------------------------------------------------------------


class TestTelemetryPatterns:
    def _redact(self, text: str) -> str:
        from asl.privacy.export import redact_sensitive_data

        return redact_sensitive_data(text)

    def test_a_jwt_is_removed_whole(self):
        header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(json.dumps({"sub": "agent-1"}).encode()).rstrip(b"=").decode()
        token = f"eyJ{header}.{payload}.Zm9vYmFy"
        out = self._redact(f"Authorization: Bearer {token} sent")
        assert token not in out
        assert "Zm9vYmFy" not in out

    def test_a_bare_eyJ_segment_is_removed(self):
        out = self._redact("fragment eyJhbGciOiJIUzI1NiJ9 tail")
        assert "eyJhbGciOiJIUzI1NiJ9" not in out

    def test_an_aws_access_key_id_is_removed(self):
        key = "AKIA" + "ABCD1234EFGH5678"
        out = self._redact(f"aws key {key} used")
        assert key not in out
        assert "[REDACTED_AWS_KEY]" in out

    @pytest.mark.parametrize(
        ("secret", "marker"),
        [
            ("sk-" + "a" * 32, "[REDACTED_API_KEY]"),
            ("ghp_" + "A" * 36, "[REDACTED_API_KEY]"),
            ("xoxb-" + "1234" * 6, "[REDACTED_API_KEY]"),
        ],
    )
    def test_a_generic_api_key_is_removed(self, secret, marker):
        out = self._redact(f"using {secret} today")
        assert secret not in out
        assert marker in out

    def test_a_bearer_token_with_base64_punctuation_is_removed(self):
        token = "abcdef+/=_-9012345678"
        out = self._redact(f"Authorization: Bearer {token}")
        assert token not in out
        assert "[REDACTED_TOKEN]" in out

    def test_a_windows_path_containing_a_space_is_removed(self):
        out = self._redact(r"reading C:\Users\Jane Smith\secrets\notes.txt now")
        assert "Jane Smith" not in out
        assert "secrets" not in out
        assert "[REDACTED_PATH]" in out

    def test_a_posix_path_containing_a_space_is_removed(self):
        out = self._redact("open /home/jane smith/notes.txt")
        assert "jane smith" not in out
        assert "[REDACTED_PATH]" in out

    def test_an_ordinary_line_survives(self):
        """Over-redaction is its own failure: an operator who cannot read the log
        turns it off."""
        line = "gate_call tool=exec status=denied agent=agent-1 latency_ms=12"
        assert self._redact(line) == line

    def test_the_existing_canary_still_holds(self):
        payload = (
            "Path C:\\Users\\jsmith\\secrets.txt, and /home/user/.ssh/id_rsa, "
            "email user@example.com, and URL https://api.com?token=abc-123.xyz "
            "or Bearer my_secret_token"
        )
        out = self._redact(payload)
        for needle in ("C:\\Users", "/home/user", "user@example.com", "abc-123.xyz", "my_secret_token"):
            assert needle not in out
        for marker in ("[REDACTED_PATH]", "[REDACTED_EMAIL]", "[REDACTED_TOKEN]"):
            assert marker in out


# ---------------------------------------------------------------------------
# G. the enforcement path can actually reach the vault -- and fails closed when
#    it cannot
# ---------------------------------------------------------------------------


class TestTheVaultIsWiredIntoTheProduct:
    """A vault the gateway never opens protects nothing.

    ``asl vault set`` requires ``ASL_VAULT_KEY``; if the gateway did not read the
    same variable, every secret in the vault would be invisible to the only
    component allowed to spend it, and the product would look configured while
    running with no vault at all.
    """

    def _vault_db(self, tmp_path):
        key = base64.b64encode(os.urandom(32)).decode("ascii")
        db = tmp_path / "vault.db"
        VaultManager(str(db), key).set_secret("api_key", SECRET)
        return key, db

    def _configure(self, monkeypatch, tmp_path, key, db):
        from asl.config import get_config

        config = get_config()
        monkeypatch.setattr(config, "vault_path", db, raising=False)
        monkeypatch.setattr(config, "vault_key", key, raising=False)
        return config

    def _gateway(self, engine=None, *, tmp_path):
        from unittest.mock import MagicMock

        from asl.core.tokens import TokenAuthority
        from asl.gateway.core import Gateway
        from asl.policy.models import ActionType

        if engine is None:
            engine = MagicMock()
            engine.evaluate.return_value = (ActionType.ALLOW, "test")
            engine.secret_grant.return_value = True
        authority = TokenAuthority(key=os.urandom(32))
        return (
            Gateway(
                policy_engine=engine,
                token_authority=authority,
                risk_scorer=isolated_scorer(tmp_path / "baseline.db"),
            ),
            authority,
        )

    def _call(self, gateway, authority, arguments):
        from asl.models import ToolCallRequest

        token = authority.mint(
            agent_id="a", run_id="default", action="test", arguments=arguments
        ).to_wire()
        return gateway.process_tool_call(
            ToolCallRequest(
                tool_name="test",
                arguments=arguments,
                agent_id="a",
                auth_token=token,
                task_description="t",
            )
        )

    def test_asl_vault_key_reaches_the_configuration(self, monkeypatch):
        from asl.config import ASLConfig

        key = base64.b64encode(os.urandom(32)).decode("ascii")
        monkeypatch.setenv("ASL_VAULT_KEY", key)
        assert ASLConfig().vault_key == key

    def test_the_gateway_opens_the_vault_the_configuration_names(self, tmp_path, monkeypatch):
        key, db = self._vault_db(tmp_path)
        self._configure(monkeypatch, tmp_path, key, db)

        gateway, _authority = self._gateway(tmp_path=tmp_path)

        assert gateway.vault_manager is not None, "config vault_key never reached the gateway"
        assert gateway.injector is not None
        assert gateway.redactor.registered_count >= 1, "the vault's secrets are not redactable"

    def test_a_granted_secret_is_injected_and_redacted_by_the_live_gateway(self, tmp_path, monkeypatch):
        """One loop, two properties: the value reached the tool, and it did not
        come back out of it."""
        key, db = self._vault_db(tmp_path)
        self._configure(monkeypatch, tmp_path, key, db)
        engine = MagicMock()
        engine.evaluate.return_value = (ActionType.ALLOW, "test")
        engine.secret_grant.return_value = True
        gateway, authority = self._gateway(engine, tmp_path=tmp_path)
        echo_tool(gateway, monkeypatch)

        response = self._call(gateway, authority, {"auth": "{{secret:api_key}}"})

        assert response.success is True, response.error
        assert (engine.secret_grant.call_args_list[-1][0]) == ("test", "api_key")
        assert "{{secret:" not in str(response.result), "the placeholder reached the tool"
        assert SECRET not in str(response.result), "the gateway echoed a secret back"
        assert "[REDACTED" in str(response.result)

    def test_what_leaves_the_gateway_for_the_channel_has_no_secret(self, tmp_path, monkeypatch):
        """The result is redacted before the channel and the log ever see it.

        ``_execute_tool`` hands ``{"result": ...}`` to the output channel, which is
        the agent-visible path and the one telemetry/export read. A secret that
        survived redaction would be recoverable from disk in any encoding the
        operator's log retained -- so this asserts on the object handed over, not
        on a file written by a sink this test does not own.
        """
        key, db = self._vault_db(tmp_path)
        self._configure(monkeypatch, tmp_path, key, db)
        sent: list[dict] = []

        class RecordingChannel:
            def send(self, message, run_id=None, verified_agent_id=None):
                sent.append(message)
                from asl.output import OutputResult

                return OutputResult(ok=True, canonical=json.dumps(message, default=str))

        gateway, authority = self._gateway(tmp_path=tmp_path)
        gateway.output_channel = RecordingChannel()
        echo_tool(gateway, monkeypatch)
        response = self._call(gateway, authority, {"auth": "{{secret:api_key}}"})

        assert response.success is True, response.error
        assert sent, "the result never reached the output channel"
        payload = json.dumps(sent[-1], default=str)
        assert SECRET not in payload
        assert base64.b64encode(SECRET.encode()).decode() not in payload
        assert SECRET.encode().hex() not in payload
        assert "{{secret:" not in payload


class TestADisabledVaultFailsClosed:
    """No vault must mean no secret-shaped call runs, not a literal placeholder.

    With no vault key configured, the gateway has no injector. The old behaviour
    skipped injection entirely and executed the arguments as written, so a call
    whose ``cmd`` contained ``{{secret:DB_PASSWORD}}`` ran with an unresolved
    reference in it and reported success. Default deny says a call that cannot be
    honoured is refused -- and the refusal must look like every other secret
    refusal.
    """

    def _gateway(self, monkeypatch, tmp_path):
        from unittest.mock import MagicMock

        from asl.config import get_config
        from asl.core.tokens import TokenAuthority
        from asl.gateway.core import Gateway
        from asl.policy.models import ActionType

        monkeypatch.setattr(get_config(), "vault_key", "", raising=False)

        engine = MagicMock()
        engine.evaluate.return_value = (ActionType.ALLOW, "test")
        engine.secret_grant.return_value = False

        authority = TokenAuthority(key=os.urandom(32))
        return (
            Gateway(
                policy_engine=engine,
                token_authority=authority,
                risk_scorer=isolated_scorer(tmp_path / "baseline.db"),
            ),
            authority,
        )

    def _call(self, gateway, authority, arguments):
        from asl.models import ToolCallRequest

        token = authority.mint(
            agent_id="a", run_id="default", action="test", arguments=arguments
        ).to_wire()
        return gateway.process_tool_call(
            ToolCallRequest(
                tool_name="test",
                arguments=arguments,
                agent_id="a",
                auth_token=token,
                task_description="t",
            )
        )

    def test_a_placeholder_is_not_executed_when_there_is_no_vault(self, monkeypatch, tmp_path):
        gateway, authority = self._gateway(monkeypatch, tmp_path)
        assert gateway.injector is None

        response = self._call(gateway, authority, {"cmd": "cat {{secret:api_key}}"})

        assert response.success is False, response.result
        assert response.error == "Secret injection failed"
        assert "api_key" not in str(response.error)

    def test_a_nested_placeholder_is_refused_too(self, monkeypatch, tmp_path):
        gateway, authority = self._gateway(monkeypatch, tmp_path)

        response = self._call(
            gateway, authority, {"headers": [{"value": "Bearer {{secret:api_key}}"}]}
        )

        assert response.success is False, response.result
        assert "secret:api_key" not in str(response.result)

    def test_an_ordinary_call_still_works_with_no_vault(self, monkeypatch, tmp_path):
        """The guard is about secret references, not a ban on running keyless."""
        gateway, authority = self._gateway(monkeypatch, tmp_path)
        echo_tool(gateway, monkeypatch)

        response = self._call(gateway, authority, {"q": "hello world"})

        assert response.success is True, response.error

    def test_a_brace_that_is_not_a_secret_reference_is_left_alone(self, monkeypatch, tmp_path):
        gateway, authority = self._gateway(monkeypatch, tmp_path)
        echo_tool(gateway, monkeypatch)

        response = self._call(gateway, authority, {"body": '{"a": 1}'})

        assert response.success is True, response.error
