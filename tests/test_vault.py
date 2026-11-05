import base64
import os
from pathlib import Path

import pytest

from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.policy.models import ActionType
from asl.vault.injector import SecretInjector
from asl.vault.redactor import OutputInspector
from asl.vault.store import VaultManager


@pytest.fixture
def master_key():
    return base64.b64encode(os.urandom(32)).decode("utf-8")


@pytest.fixture
def vault(tmp_path: Path, master_key):
    return VaultManager(str(tmp_path / "vault.db"), master_key)


def test_vault_encryption(vault):
    vault.set_secret("my_token", "super_secret_value")
    assert vault.get_secret("my_token") == "super_secret_value"
    assert "my_token" in vault.list_secrets()


def test_vault_requires_32_byte_key():
    with pytest.raises(ValueError, match="32 bytes"):
        VaultManager("db.db", base64.b64encode(os.urandom(16)).decode("utf-8"))


def test_secret_injector(vault):
    """R5 note: this fixture used to build the injector with no policy attached.

    That expectation was the defect itself -- 4.2 makes expansion a per-tool,
    per-key grant, so the test now names the grant it relies on. The assertions
    about what gets expanded are unchanged.
    """
    vault.set_secret("api_key", "sk-1234")
    injector = SecretInjector(
        vault, grants=lambda tool, key: (tool, key) in {("http", "api_key")}
    )

    args = {
        "url": "https://api.example.com",
        "headers": {"Authorization": "Bearer {{secret:api_key}}"},
        "tags": ["prod", "{{secret:api_key}}"],
    }

    injected = injector.inject_arguments(args, tool_name="http")
    assert injected["headers"]["Authorization"] == "Bearer sk-1234"
    assert injected["tags"][1] == "sk-1234"


def test_secret_injector_missing_secret(vault):
    injector = SecretInjector(vault)
    with pytest.raises(ValueError, match="not found"):
        injector.inject_arguments({"key": "{{secret:unknown}}"})


def test_output_redactor():
    redactor = OutputInspector()
    redactor.register_secret("my_super_secret")

    # Too short secret should not be registered
    redactor.register_secret("abc")

    text = "The token is my_super_secret. Also abc."
    redacted = redactor.redact(text)

    assert "my_super_secret" not in redacted
    assert "[REDACTED]" in redacted
    assert "abc" in redacted  # Was not redacted


def test_gateway_integration(vault, monkeypatch, tmp_path):
    from unittest.mock import MagicMock

    from asl.core.tokens import TokenAuthority
    from asl.risk.scorer import RiskScorer

    vault.set_secret("token", "secret123")

    engine = MagicMock()
    engine.evaluate.return_value = (ActionType.ALLOW, "test")

    # Initialize gateway with vault
    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(
        policy_engine=engine,
        vault_manager=vault,
        token_authority=authority,
        # Baseline of its own: Gateway() otherwise opens the session-wide
        # behaviour baseline, and another test file's traffic for agent "a"
        # makes this call look anomalous (risk 55), so it stalls in the
        # approval path instead of reaching injection and redaction.
        risk_scorer=RiskScorer(
            str(tmp_path / "baseline.db"), False, "http://127.0.0.1:1"
        ),
    )

    # Group 5, item 5.5: ``_execute_tool`` no longer mocks its own backend (it used
    # to return the argument tree as the result). This test is about redaction of a
    # spent secret, so a TEST-ONLY echo double stands in for the tool and the
    # injected value reaches the redactor the same way it did before.
    import json

    monkeypatch.setattr(
        gateway, "_run_tool", lambda tool_name, arguments: json.dumps(dict(arguments))
    )

    arguments = {"auth": "{{secret:token}}"}
    # R5: this call used to reach secret injection and execution with no
    # capability token at all -- an unauthenticated request spending another
    # agent's secrets. The token is the identity the enforcement path keys on,
    # so the fixture now presents one (the redaction expectations are unchanged).
    token = authority.mint(
        agent_id="a", run_id="default", action="test", arguments=arguments
    ).to_wire()

    req = ToolCallRequest(
        tool_name="test",
        arguments=arguments,
        agent_id="a",
        auth_token=token,
        task_description="t",
    )

    res = gateway.process_tool_call(req)
    # The injected value went to the tool; what comes back has been redacted.
    assert res.success is True
    assert "secret123" not in res.result
    assert "[REDACTED]" in res.result
