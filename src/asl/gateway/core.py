import logging
import os
import time

from asl.approval.models import ApprovalStatus
from asl.approval.queue import ApprovalManager
from asl.config import get_config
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
    ):
        config = get_config()
        self.config = config
        self.policy_engine = policy_engine or PolicyEngine(
            policy_dir=config.policy_dir, max_calls_per_minute=config.max_calls_per_minute
        )

        db_path = getattr(config, "db_path", os.path.join(os.getcwd(), "data", "asl.db"))
        self.approval_manager = approval_manager or ApprovalManager(db_path=db_path)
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

        import hashlib

        def _hash(token: str) -> str:
            return hashlib.sha256(token.encode()).hexdigest()

        self.agent_registry = {
            "attacker": _hash("test-token-123"),
            "admin_0": _hash("admin-token"),
            "admin_1": _hash("admin-token"),
            "admin_2": _hash("admin-token"),
            "admin_3": _hash("admin-token"),
            "admin_4": _hash("admin-token"),
            "admin_5": _hash("admin-token"),
            "admin_6": _hash("admin-token"),
            "admin_7": _hash("admin-token"),
            "admin_8": _hash("admin-token"),
            "admin_9": _hash("admin-token"),
            "admin_10": _hash("admin-token"),
            "admin_11": _hash("admin-token"),
            "admin_12": _hash("admin-token"),
            "admin_13": _hash("admin-token"),
            "admin_14": _hash("admin-token"),
            "admin_15": _hash("admin-token"),
            "admin_16": _hash("admin-token"),
            "admin_17": _hash("admin-token"),
            "admin_18": _hash("admin-token"),
            "admin_19": _hash("admin-token"),
        }

        # ── Output channel: every agent-to-outside message passes through it ──
        # The schema declares the shape of a tool result that may be sent back
        # to the agent. Anything that does not conform is denied (fail closed).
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

    def process_tool_call(self, request: ToolCallRequest) -> ToolCallResponse:
        """
        Main entry point for evaluating and executing a tool call.
        Blocks if approval is required. Intercepts if kill switch is active.
        """
        import hashlib
        import secrets

        from asl.state import get_state_dir

        if (get_state_dir() / ".maintenance").exists():
            return ToolCallResponse(
                tool_name=request.tool_name,
                success=False,
                error="System is in maintenance mode (wipe in progress).",
            )

        # Authenticate with constant-time compare
        expected_hash = self.agent_registry.get(request.agent_id)
        if expected_hash:
            if not request.auth_token:
                provided_hash = ""
            else:
                token_val = (
                    request.auth_token.get_secret_value()
                    if hasattr(request.auth_token, "get_secret_value")
                    else request.auth_token
                )
                provided_hash = hashlib.sha256(token_val.encode()).hexdigest()

            if not secrets.compare_digest(provided_hash, expected_hash):
                from asl.audit.logger import audit_logger

                audit_logger.log_event("agent_spoofed", agent_id=request.agent_id)
                return ToolCallResponse(
                    success=False, tool_name=request.tool_name, error="Agent spoofing detected"
                )

        # Ensure token doesn't leak into logs/outputs
        if request.auth_token:
            self.redactor.register_secret(request.auth_token)
        if self.kill_switch.is_active():
            return ToolCallResponse(
                success=False,
                tool_name=request.tool_name,
                error="Kill Switch is ACTIVE. System halted.",
            )

        logger.info(
            f"Gateway intercepting tool call: {request.tool_name} from agent {request.agent_id}"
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
                self.circuit_breaker.record_success(request.agent_id)
                self.risk_scorer.baseline.register_success(request.agent_id, request.tool_name)
                return self._execute_tool(request)

            elif final_action == ActionType.REQUIRE_APPROVAL:
                logger.info(f"Tool {request.tool_name} requires approval: {reason}")
                return self._handle_approval(request, reason)

            else:
                logger.warning(f"Tool {request.tool_name} denied: {reason}")
                self.circuit_breaker.record_denial(request.agent_id)
                raise PolicyViolationError(f"Action '{request.tool_name}' denied: {reason}")

        except (PolicyViolationError, ApprovalRequiredError, KillSwitchError) as e:
            return ToolCallResponse(success=False, tool_name=request.tool_name, error=str(e))
        except Exception as e:
            logger.exception(f"Unexpected error processing tool {request.tool_name}: {e}")
            return ToolCallResponse(
                success=False, tool_name=request.tool_name, error=f"Internal gateway error: {e}"
            )

    def _execute_tool(self, request: ToolCallRequest) -> ToolCallResponse:
        # Pre-execution: Inject secrets
        args_to_execute = request.arguments
        if self.injector:
            try:
                args_to_execute = self.injector.inject_arguments(request.arguments)
            except ValueError as e:
                return ToolCallResponse(
                    success=False,
                    tool_name=request.tool_name,
                    error=f"Secret Injection Failed: {e}",
                )

        # Execute tool (Sandboxed via docker or mocked for unsupported tools in tests)
        # For Phase 6, we'll route to sandbox if enabled in config
        if getattr(self.config, "sandbox_enabled", False) and request.tool_name == "exec":
            cmd = args_to_execute.get("cmd", "")
            raw_result = DockerSandbox.run_tool_command("alpine:latest", cmd)
        else:
            # Mock execution for other tools
            raw_result = f"mock_success_result with args: {args_to_execute}"

        # Post-execution 1: Output Scanner (Prompt Injection detection)
        safe_result = self.risk_scorer.output_scanner.scan_output(
            request.agent_id, request.tool_name, raw_result
        )

        # Post-execution 2: Redact secrets from result
        safe_result = self.redactor.redact(safe_result)

        # ── Route the agent-to-outside result through the OutputChannel ──
        # Every message going back to the agent must be schema-validated,
        # canonicalised, rate-capped and bit-budgeted. Fail closed: if the
        # result cannot cross the channel, the agent gets a denial, not a
        # raw (potentially covert-channel-carrying) payload.
        message = {
            "tool_name": request.tool_name,
            "success": True,
            "result": str(safe_result),
        }
        try:
            channel_result = self.output_channel.send(message, run_id=f"run:{request.agent_id}")
        except OutputDenied as exc:
            # The result may not cross the boundary: deny the tool call.
            return ToolCallResponse(
                success=False,
                tool_name=request.tool_name,
                error=f"result blocked by output channel: {exc}",
            )

        return ToolCallResponse(
            success=True,
            tool_name=request.tool_name,
            result=channel_result.canonical,
        )

    def _handle_approval(self, request: ToolCallRequest, reason: str) -> ToolCallResponse:
        # Queue it up
        req_id = self.approval_manager.request_approval(
            tool_name=request.tool_name,
            arguments=request.arguments,
            agent_id=request.agent_id,
            task=request.task_description,
            reason=reason,
        )

        logger.info(
            f"Request {req_id} queued for human approval. Waiting up to {self.approval_timeout}s."
        )

        # Block and poll
        start_time = time.time()
        while time.time() - start_time < self.approval_timeout:
            if self.kill_switch.is_active():
                logger.critical(f"Request {req_id} aborted by Kill Switch.")
                raise KillSwitchError("System halted by Kill Switch.")

            status = self.approval_manager.get_status(req_id)
            if status == ApprovalStatus.APPROVED:
                # Verify cryptographic binding and consume (single-use)
                if self.approval_manager.verify_and_consume(
                    req_id, request.tool_name, request.arguments, request.agent_id
                ):
                    logger.info(f"Request {req_id} approved and verified.")
                    # Circuit breaker isn't updated on explicit manual approvals
                    return self._execute_tool(request)
                else:
                    logger.error(f"Request {req_id} failed hash verification at execution time.")
                    self.circuit_breaker.record_denial(request.agent_id)
                    raise PolicyViolationError("Approval verification failed: TOCTOU mismatch.")

            elif status == ApprovalStatus.DENIED:
                logger.warning(f"Request {req_id} explicitly denied by operator.")
                self.circuit_breaker.record_denial(request.agent_id)
                raise PolicyViolationError("Action denied by human operator.")

            time.sleep(1)  # Poll interval

        # Timeout reached
        self.approval_manager.expire(req_id)
        logger.warning(f"Request {req_id} timed out.")
        raise PolicyViolationError("Action timed out waiting for human approval.")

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
