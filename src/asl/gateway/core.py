"""Central gateway that intercepts all agent tool calls.

Hardened (Group 1, items 1.1, 1.5):
* The hardcoded agent_registry is removed. Every request must present a valid
  cryptographic capability token; unregistered IDs and missing tokens are
  rejected (fail closed).
* agent_id is derived only from the verified token payload -- never from a
  client-supplied header.
* Internal errors return a generic message plus a correlation id; details go
  only to server logs.
"""

import hashlib
import logging
import os
import time
import uuid

from asl.approval.models import ApprovalStatus
from asl.approval.queue import ApprovalManager
from asl.config import get_config
from asl.core.tokens import TokenAuthority, TokenError
from asl.exceptions import ApprovalRequiredError, KillSwitchError, PolicyViolationError
from asl.models import ToolCallRequest, ToolCallResponse
from asl.output import OutputChannel, OutputDenied, Schema
from asl.policy.engine import PolicyEngine
from asl.policy.models import ActionType
from asl.risk.scorer import RiskScorer
from asl.safety.circuit_breaker import CircuitBreaker
from asl.safety.kill_switch import KillSwitch
from asl.sandbox.docker import DockerSandbox
from asl.vault.injector import SecretInjector
from asl.vault.redactor import OutputInspector
from asl.vault.store import VaultManager

logger = logging.getLogger(__name__)


class Gateway:
    """
    Central gateway that intercepts all agent tool calls.
    Uses PolicyEngine to evaluate rules and enforces Default Deny.
    """

    def __init__(
        self,
        policy_engine: PolicyEngine | None = None,
        approval_manager: ApprovalManager | None = None,
        kill_switch: KillSwitch | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        vault_manager: VaultManager | None = None,
        risk_scorer: RiskScorer | None = None,
        output_channel: OutputChannel | None = None,
        token_authority: TokenAuthority | None = None,
    ):
        config = get_config()
        self.config = config
        self.policy_engine = policy_engine or PolicyEngine(
            policy_dir=config.policy_dir, max_calls_per_minute=config.max_calls_per_minute
        )

        db_path = getattr(config, "db_path", os.path.join(os.getcwd(), "data", "asl.db"))
        self.approval_manager = approval_manager or ApprovalManager(db_path=db_path)
        if approval_manager is None:
            # This process owns the queue. A request still PENDING from a
            # previous run has no waiter here, so no approval of it can ever be
            # honoured -- expire those, and only those, at startup.
            self.approval_manager.expire_stale_pending()
        self.approval_timeout = getattr(config, "approval_timeout_seconds", 300)

        ks_path = getattr(
            config,
            "kill_switch_file",
            getattr(config, "kill_switch_path", os.path.join(os.getcwd(), "data", "killswitch.db")),
        )
        self.kill_switch = kill_switch or KillSwitch(db_path=ks_path)
        self.circuit_breaker = circuit_breaker or CircuitBreaker(self.kill_switch)

        vault_path = getattr(config, "vault_path", os.path.join(os.getcwd(), "data", "vault.db"))
        vault_key = getattr(config, "vault_key", "")
        if vault_manager:
            self.vault_manager = vault_manager
        elif vault_key:
            self.vault_manager = VaultManager(db_path=vault_path, master_key_b64=vault_key)
        else:
            self.vault_manager = None  # Vault disabled if no key

        self.redactor = OutputInspector()
        if self.vault_manager:
            # Register all known secrets with redactor at startup
            for key in self.vault_manager.list_secrets():
                secret_val = self.vault_manager.get_secret(key)
                if secret_val:
                    self.redactor.register_secret(secret_val)

        self.injector = SecretInjector(self.vault_manager) if self.vault_manager else None

        # Risk Scorer initialization
        if risk_scorer:
            self.risk_scorer = risk_scorer
        else:
            baseline_db = os.path.join(os.getcwd(), "data", "asl_baseline.db")
            intent_enabled = getattr(config, "enable_intent_check", False)
            ollama_url = getattr(config, "ollama_base_url", "http://127.0.0.1:11434")
            self.risk_scorer = RiskScorer(baseline_db, intent_enabled, ollama_url)

        # ── Token authority: every request must present a valid token ──
        # The authority is injected (defaults to a real TokenAuthority with the
        # core signing key). The core derives agent_id only from the verified
        # token payload, never from a client-supplied header.
        if token_authority is not None:
            self.token_authority = token_authority
        else:
            try:
                self.token_authority = TokenAuthority()
            except TokenError:
                # Try reading the key from ASL_CORE_KEY_PATH
                key_path = os.environ.get("ASL_CORE_KEY_PATH")
                if key_path:
                    try:
                        from pathlib import Path

                        key_bytes = bytes.fromhex(Path(key_path).read_text(encoding="ascii").strip())
                        self.token_authority = TokenAuthority(key=key_bytes)
                    except (OSError, ValueError, TokenError):
                        self.token_authority = None
                else:
                    self.token_authority = None

        # ── Output channel: every agent-to-outside message passes through it ──
        self.output_channel = output_channel or OutputChannel(
            Schema(
                {
                    "type": "object",
                    "properties": {
                        "tool_name": {"type": "string", "maxLength": 256},
                        "success": {"type": "boolean"},
                        "result": {
                            "type": "string",
                            "maxLength": 4096,
                        },
                        "error": {"type": "string", "maxLength": 512},
                    },
                    "required": ["tool_name", "success"],
                    "additionalProperties": False,
                }
            ),
            max_message_bytes=4096,
            max_run_bytes=65536,
            max_run_bits=524288,
            rate_max_messages=100,
            rate_window_seconds=60.0,
        )

    # -- authentication ------------------------------------------------------

    def _authenticate(self, request: ToolCallRequest) -> str | None:
        """
        Authenticate the request via its capability token.

        Returns the verified agent_id on success, or None when the request
        is unauthenticated (missing or invalid token). Fail closed: no
        token, no access.
        """
        token_wire = None
        if request.auth_token:
            token_val = (
                request.auth_token.get_secret_value()
                if hasattr(request.auth_token, "get_secret_value")
                else request.auth_token
            )
            token_wire = str(token_val)

        if not token_wire:
            # No token at all: reject, never skip auth.
            logger.warning("Tool call rejected: no capability token presented")
            return None

        try:
            token = self.token_authority.verify(
                token_wire,
                agent_id=None,  # Do not trust client-supplied agent_id
                run_id=request.run_id,
                action=request.tool_name,
                arguments=request.arguments,
            )
        except Exception as exc:
            # Log the specific failure for debugging, but return None (fail closed)
            logger.warning(
                "Tool call rejected: capability token verification failed (%s)",
                type(exc).__name__,
            )
            return None

        # Derive agent_id only from the verified token payload.
        return token.agent_id

    def _generic_error(self, tool_name: str, exc: Exception) -> ToolCallResponse:
        """Return a generic error with a correlation id; details logged only."""
        corr_id = str(uuid.uuid4())
        logger.exception(
            "Gateway error processing %s (correlation_id=%s): %s",
            tool_name,
            corr_id,
            exc,
        )
        return ToolCallResponse(
            success=False,
            tool_name=tool_name,
            error=f"Internal gateway error (ref {corr_id[:8]})",
        )

    def process_tool_call(self, request: ToolCallRequest) -> ToolCallResponse:
        """
        Main entry point for evaluating and executing a tool call.
        Blocks if approval is required. Intercepts if kill switch is active.

        Authentication happens first: a request with no valid token learns
        nothing about system state (maintenance, kill switch, policy) and no
        per-agent store is touched.
        """

        # ── Authentication: every request needs a valid token ──
        verified_agent_id = self._authenticate(request)
        if verified_agent_id is None:
            return ToolCallResponse(
                success=False,
                tool_name=request.tool_name,
                error="Authentication required: no valid capability token",
            )

        # Derive agent_id only from the verified token payload.
        agent_id = verified_agent_id

        response = self._authorized_call(request, agent_id)
        # Server-side identity for callers that route per-agent state (output
        # channel key, audit). It stays None for unauthenticated rejections.
        response.authenticated_agent_id = agent_id
        return response

    def _authorized_call(self, request: ToolCallRequest, agent_id: str) -> ToolCallResponse:
        """Evaluate, approve and execute a request that already authenticated.

        ``agent_id`` is the verified identity. The request is rebound to it so
        every downstream store -- taint registry, behaviour baseline, circuit
        breaker, approval queue, audit -- is keyed on the token, never on a
        client-supplied label.
        """
        from asl.state import get_state_dir

        if (get_state_dir() / ".maintenance").exists():
            return ToolCallResponse(
                tool_name=request.tool_name,
                success=False,
                error="System is in maintenance mode (wipe in progress).",
            )

        request.agent_id = agent_id

        # Ensure token doesn't leak into logs/outputs
        if request.auth_token:
            self.redactor.register_secret(request.auth_token.get_secret_value())
        if self.kill_switch.is_active():
            return ToolCallResponse(
                success=False,
                tool_name=request.tool_name,
                error="Kill Switch is ACTIVE. System halted.",
            )

        logger.info(
            f"Gateway intercepting tool call: {request.tool_name} from agent {agent_id}"
        )

        try:
            # 1. Risk Evaluation
            risk_score, risk_reasons = self.risk_scorer.evaluate(request)
            risk_action = ActionType.ALLOW
            combined_reason = ""

            if risk_score >= 71:
                risk_action = ActionType.DENY
                combined_reason = f"[RISK SCORE {risk_score}] " + "; ".join(risk_reasons)
            elif risk_score >= 31:
                risk_action = ActionType.REQUIRE_APPROVAL
                combined_reason = f"[RISK SCORE {risk_score}] " + "; ".join(risk_reasons)

            # 2. Policy Evaluation
            policy_action, policy_reason = self.policy_engine.evaluate(request)

            # 3. Restrictive Combination (DENY > REQUIRE_APPROVAL > ALLOW)
            final_action = policy_action
            if risk_action == ActionType.DENY or policy_action == ActionType.DENY:
                final_action = ActionType.DENY
            elif risk_action == ActionType.REQUIRE_APPROVAL:
                final_action = ActionType.REQUIRE_APPROVAL

            # Combine reasons
            reason = combined_reason + (" | " + policy_reason if policy_reason else "")

            if final_action == ActionType.ALLOW:
                logger.info(f"Tool {request.tool_name} allowed: {reason}")
                self.circuit_breaker.record_success(agent_id)
                self.risk_scorer.baseline.register_success(agent_id, request.tool_name)
                return self._execute_tool(request, agent_id)

            elif final_action == ActionType.REQUIRE_APPROVAL:
                logger.info(f"Tool {request.tool_name} requires approval: {reason}")
                return self._handle_approval(request, reason, agent_id)

            else:
                logger.warning(f"Tool {request.tool_name} denied: {reason}")
                self.circuit_breaker.record_denial(agent_id)
                raise PolicyViolationError(f"Action '{request.tool_name}' denied: {reason}")

        except (PolicyViolationError, ApprovalRequiredError, KillSwitchError) as e:
            return ToolCallResponse(success=False, tool_name=request.tool_name, error=str(e))
        except Exception as e:
            return self._generic_error(request.tool_name, e)

    def _execute_tool(self, request: ToolCallRequest, agent_id: str) -> ToolCallResponse:
        # Pre-execution: Inject secrets
        args_to_execute = request.arguments
        if self.injector:
            try:
                args_to_execute = self.injector.inject_arguments(request.arguments)
            except ValueError as e:
                return ToolCallResponse(
                    success=False,
                    tool_name=request.tool_name,
                    error="Secret injection failed",
                )

        # Execute tool (Sandboxed via docker or mocked for unsupported tools in tests)
        if getattr(self.config, "sandbox_enabled", False) and request.tool_name == "exec":
            cmd = args_to_execute.get("cmd", "")
            raw_result = DockerSandbox.run_tool_command("alpine:latest", cmd)
        else:
            raw_result = f"mock_success_result with args: {args_to_execute}"

        # Post-execution 1: Output Scanner (Prompt Injection detection)
        safe_result = self.risk_scorer.output_scanner.scan_output(
            agent_id, request.tool_name, raw_result
        )

        # Post-execution 2: Redact secrets from result
        safe_result = self.redactor.redact(safe_result)

        # ── Route the agent-to-outside result through the OutputChannel ──
        message = {
            "tool_name": request.tool_name,
            "success": True,
            "result": str(safe_result),
        }
        try:
            channel_result = self.output_channel.send(message, run_id=f"run:{agent_id}")
        except OutputDenied as exc:
            return ToolCallResponse(
                success=False,
                tool_name=request.tool_name,
                error="Result blocked by output channel",
            )

        return ToolCallResponse(
            success=True,
            tool_name=request.tool_name,
            result=channel_result.canonical,
        )

    def _handle_approval(
        self, request: ToolCallRequest, reason: str, agent_id: str
    ) -> ToolCallResponse:
        # Queue it up
        req_id = self.approval_manager.request_approval(
            tool_name=request.tool_name,
            arguments=request.arguments,
            agent_id=agent_id,
            task=request.task_description,
            reason=reason,
        )

        logger.info(
            f"Request {req_id} queued for human approval. Waiting up to {self.approval_timeout}s."
        )

        # Block and poll (bounded; approvals are synchronous in this version)
        start_time = time.time()
        try:
            while time.time() - start_time < self.approval_timeout:
                if self.kill_switch.is_active():
                    logger.critical(f"Request {req_id} aborted by Kill Switch.")
                    raise KillSwitchError("System halted by Kill Switch.")

                status = self.approval_manager.get_status(req_id)
                if status == ApprovalStatus.APPROVED:
                    if self.approval_manager.verify_and_consume(
                        req_id, request.tool_name, request.arguments, agent_id
                    ):
                        logger.info(f"Request {req_id} approved and verified.")
                        return self._execute_tool(request, agent_id)
                    else:
                        logger.error(
                            f"Request {req_id} failed hash verification at execution time."
                        )
                        self.circuit_breaker.record_denial(agent_id)
                        raise PolicyViolationError("Approval verification failed: TOCTOU mismatch.")

                elif status == ApprovalStatus.DENIED:
                    logger.warning(f"Request {req_id} explicitly denied by operator.")
                    self.circuit_breaker.record_denial(agent_id)
                    raise PolicyViolationError("Action denied by human operator.")

                time.sleep(1)  # Poll interval

            logger.warning(f"Request {req_id} timed out.")
            raise PolicyViolationError("Action timed out waiting for human approval.")
        finally:
            # Nobody is waiting on this request any more. Withdraw it so the
            # operator cannot approve a call that no longer has a runner; the
            # compare-and-set is a no-op once the row is already terminal.
            self.approval_manager.expire(req_id)

    def sanitize_outbound(self, message: dict, run_id: str) -> str | None:
        """Route an arbitrary outbound message through the OutputChannel.

        Returns the canonical text if the message may cross the boundary, or
        ``None`` if it is denied. Used by the MCP layer to ensure every
        agent-to-outside message passes the channel.
        """
        try:
            result = self.output_channel.send(message, run_id=run_id)
            return result.canonical
        except OutputDenied:
            return None
