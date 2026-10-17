"""
Tests for ASL configuration loading and security defaults.
"""

import ipaddress
import socket
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from asl.config import ASLConfig, get_config


def test_default_config_is_local_only() -> None:
    """Verify that the default configuration specifies host 127.0.0.1."""
    config = ASLConfig()
    assert config.host == "127.0.0.1"


def test_config_loads_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify configuration loads settings from ASL_ prefixed environment variables."""
    monkeypatch.setenv("ASL_PORT", "9200")
    config = ASLConfig()
    assert config.port == 9200


def test_config_host_is_local_by_default() -> None:
    """Verify default host binds only to a loopback/local address."""
    config = ASLConfig()
    ip = ipaddress.ip_address(config.host)
    assert ip.is_loopback, f"Default host {config.host} is not a loopback interface"


def test_config_singleton() -> None:
    """Verify get_config() returns the same singleton instance across multiple calls."""
    config1 = get_config()
    config2 = get_config()
    assert config1 is config2


def test_config_has_safe_defaults() -> None:
    """Verify default config enforces safe timeouts, rate limits, and sandbox resource limits."""
    config = ASLConfig()
    # Approval timeout check
    assert config.approval_timeout > 0
    assert config.approval_timeout_seconds > 0
    # Rate limit check
    assert config.max_calls_per_minute > 0
    # Sandbox resource limits check
    assert config.docker_memory_limit is not None and len(config.docker_memory_limit) > 0
    assert config.docker_cpu_limit > 0
    assert config.docker_timeout_seconds > 0


def test_config_budget_limits_map_onto_the_kill_path_budget() -> None:
    """The configured run limits are a valid Budget and fire when reached (P1b, I11)."""
    from asl.core.kill import Budget

    config = ASLConfig()
    budget = Budget(
        max_steps=config.run_max_steps,
        max_seconds=config.run_max_seconds,
        max_spend=config.run_max_spend,
    )
    assert budget.check() is None  # nothing charged yet
    budget.charge_step(config.run_max_steps)
    signal = budget.check()
    assert signal is not None and signal.path == "budget"


def test_config_no_network_on_load(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify initializing configuration makes zero external network calls."""
    mock_connect = MagicMock()
    monkeypatch.setattr(socket.socket, "connect", mock_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", mock_connect)

    _ = ASLConfig()
    _ = get_config()
    mock_connect.assert_not_called()


def test_test_config_fixture():
    pass

