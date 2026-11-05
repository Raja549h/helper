"""
Configuration loading for ASL.
Uses Pydantic BaseSettings for typed configuration from environment variables.
Defaults prioritize privacy and fail-closed security.
"""

import ipaddress
import logging
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from asl.state import get_state_dir

logger = logging.getLogger(__name__)


def _state(name: str) -> Path:
    return get_state_dir() / name


class ASLConfig(BaseSettings):
    """
    ASL Configuration.
    Defaults to local-only, zero-telemetry, and explicit paths.
    State files default to per-user app-data directory.
    """

    host: str = "127.0.0.1"  # Default 127.0.0.1 means no external access.
    port: int = 8500

    policy_dir: Path = Path("policies")
    log_dir: Path = Path("logs")

    # Use Field(default_factory) to ensure get_state_dir() is evaluated dynamically
    # so that environment overrides (like in tests) are respected.
    from pydantic import Field

    db_path: Path = Field(default_factory=lambda: _state("asl.db"))
    vault_path: Path = Field(default_factory=lambda: _state("vault.db"))
    vault_key: str = ""
    kill_switch_file: Path = Field(default_factory=lambda: _state("killswitch.db"))
    audit_log_path: Path = Field(default_factory=lambda: _state("asl_audit.jsonl"))
    baseline_db_path: Path = Field(default_factory=lambda: _state("asl_baseline.db"))

    approval_timeout_seconds: int = 300
    max_calls_per_minute: int = 60

    #: Extra checks on the tool result the gateway is about to serve: a per-agent
    #: output quota and a measurement of whether the result still carries a
    #: covert channel the boundary does not collapse. Off by default because it
    #: can refuse work a run would otherwise have served; on in the strict
    #: profile. The channel's own schema, canonicalisation, caps and rate stay on
    #: either way -- this flag only ever adds checks.
    strict_output: bool = False
    #: Bytes one verified agent may still put on the wire in a run, counted before
    #: the result is served. Kept below the channel's per-run byte cap.
    strict_output_quota_bytes: int = 16384

    enable_dashboard: bool = True
    enable_intent_check: bool = False

    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"
    log_level: str = "INFO"

    sandbox_enabled: bool = True  # Docker is default
    unsafe_local: bool = False  # Must be explicitly set to bypass Docker
    docker_memory_limit: str = "256m"
    docker_cpu_limit: float = 0.5
    #: The container image every sandboxed tool call runs in, pinned by content
    #: digest (``<image>@sha256:<64 hex>``). Empty means "no container backend is
    #: configured", and the gateway falls back to the process sandbox -- it never
    #: falls back to an unpinned tag.
    sandbox_image_digest: str = ""

    # Privacy
    store_raw_data: bool = False
    retention_days: int = 0
    docker_timeout_seconds: int = 30

    # Kill-path budget (P1b, Section C). A run is halted when any of its limits
    # is reached. These are the defaults the gateway applies to a new run and
    # may override per run; a value of ``None`` means that limit is not enforced.
    run_max_steps: int | None = 1000
    run_max_seconds: float | None = 3600.0
    run_max_spend: float | None = 5.0

    model_config = SettingsConfigDict(
        env_prefix="ASL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def approval_timeout(self) -> int:
        """Convenience property for approval timeout."""
        return self.approval_timeout_seconds

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str) -> str:
        """Ensure host is a local/private IP."""
        try:
            ip = ipaddress.ip_address(v)
            if not ip.is_private and not ip.is_loopback:
                logger.warning(
                    f"Host IP {v} is not private/loopback. This may expose ASL externally."
                )
        except ValueError:
            logger.warning(f"Host {v} is not a valid IP address. Ensure it is private.")
        return v

    @field_validator("port")
    @classmethod
    def validate_port(cls, v: int) -> int:
        """Ensure port is within valid range."""
        if not (1 <= v <= 65535):
            raise ValueError("Port must be between 1 and 65535.")
        return v

    @field_validator("sandbox_image_digest")
    @classmethod
    def validate_sandbox_image(cls, v: str) -> str:
        """A configured sandbox image is accepted only when pinned by digest.

        Checked at load, not at first execution: ``alpine:latest`` in the config
        looks like a pin and reads as one in a review, but whoever controls the
        registry can move that tag under the deployment.
        """
        if not v:
            return v
        from asl.sandbox.docker import SandboxGuardError, pinned_image_reference

        try:
            return pinned_image_reference(v)
        except SandboxGuardError as exc:
            raise ValueError(str(exc)) from exc


# Alias for compatibility
Config = ASLConfig

# Module-level singleton
_config: ASLConfig | None = None


def get_config() -> ASLConfig:
    """Create and return a singleton ASLConfig instance."""
    global _config
    if _config is None:
        _config = ASLConfig()
    return _config
