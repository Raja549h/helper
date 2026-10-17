import os
import pytest
import base64
from pathlib import Path

from asl.vault.store import VaultManager
from asl.vault.injector import SecretInjector
from asl.vault.redactor import OutputInspector
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.policy.models import ActionType

@pytest.fixture
def master_key():
    return base64.b64encode(os.urandom(32)).decode('utf-8')

@pytest.fixture
def vault(tmp_path: Path, master_key):
    return VaultManager(str(tmp_path / "vault.db"), master_key)

def test_vault_encryption(vault):
    vault.set_secret("my_token", "super_secret_value")
    assert vault.get_secret("my_token") == "super_secret_value"
    assert "my_token" in vault.list_secrets()
    
def test_vault_requires_32_byte_key():
    with pytest.raises(ValueError, match="32 bytes"):
        VaultManager("db.db", base64.b64encode(os.urandom(16)).decode('utf-8'))

def test_secret_injector(vault):
    vault.set_secret("api_key", "sk-1234")
    injector = SecretInjector(vault)
    
    args = {
        "url": "https://api.example.com",
        "headers": {
            "Authorization": "Bearer {{secret:api_key}}"
        },
        "tags": ["prod", "{{secret:api_key}}"]
    }
    
    injected = injector.inject_arguments(args)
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
    assert "abc" in redacted # Was not redacted

def test_gateway_integration(vault):
    from unittest.mock import MagicMock
    vault.set_secret("token", "secret123")
    
    engine = MagicMock()
    engine.evaluate.return_value = (ActionType.ALLOW, "test")
    
    # Initialize gateway with vault
    gateway = Gateway(policy_engine=engine, vault_manager=vault)
    
    req = ToolCallRequest(
        tool_name="test",
        arguments={"auth": "{{secret:token}}"},
        agent_id="a",
        task_description="t"
    )
    
    res = gateway.process_tool_call(req)
    # The gateway mocks execution and returns the executed args in the result string
    # Because of redaction, "secret123" should be redacted.
    assert res.success is True
    assert "secret123" not in res.result
    assert "[REDACTED]" in res.result
