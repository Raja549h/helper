"""Central gateway that intercepts all agent tool calls.

Hardened (Group 1, items 1.1, 1.5):
* The hardcoded agent_registry is removed. Every request must present a valid
  cryptographic capability token; unregistered IDs and missing tokens are
  rejected (fail closed).
* agent_id is derived only from the verified token payload -- never from a
  client-supplied header.
* Internal errors return a generic message plus a correlation id; details go
  only to server logs.

Hardened (Group 2, item 2.2):
* The arguments the policy evaluated are the arguments that execute. The tree is
  canonicalised once, bound to the request, digested, and re-checked before the
  tool runs; the tool receives an immutable deep copy, never the raw input.
"""

import copy
import logging
import os
import time
import uuid
from types import MappingProxyType

from asl.approval.models import ApprovalStatus
from asl.approval.queue import ApprovalManager
from asl.config import get_config
from asl.core.canonical import CanonicalizationError, canonical_hash
from asl.core.tokens import TokenAuthority, TokenError
from asl.exceptions import ApprovalRequiredError, KillSwitchError, PolicyViolationError
from asl.models import ToolCallRequest, ToolCallResponse
from asl.output import OutputChannel, OutputDenied, Schema
from asl.policy.engine import PolicyEngine
from asl.policy.models import ActionType
from asl.policy.sanitize import SecuritySanitizer
from asl.risk.scorer import RiskScorer
from asl.safety.circuit_breaker import CircuitBreaker
from asl.safety.kill_switch import KillSwitch
from asl.sandbox.docker import DockerSandbox
from asl.vault.injector import SecretInjector, contains_secret_reference
from asl.vault.redactor import OutputInspector
from asl.vault.store import VaultError, VaultManager

logger = logging.getLogger(__name__)

#: Returned by the digest helper when the tree cannot be canonicalised at all.
UNDIGESTABLE = object()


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
            self.redactor.sync_with_vault(self.vault_manager)

        self.injector = (
            SecretInjector(self.vault_manager, grants=self._secret_grant)
            if self.vault_manager
            else None
        )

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

    # -- argument integrity --------------------------------------------------

    @staticmethod
    def _arguments_digest(arguments):
        """A digest over the whole tree, or UNDIGESTABLE if it cannot be serialised.

        An undigestible tree cannot be guarded, so it cannot be authorised.
        """
        try:
            return canonical_hash(arguments)
        except CanonicalizationError:
            return UNDIGESTABLE

    @staticmethod
    def _immutable_copy(value):
        """Deep-freeze a tree so nothing downstream can re-shape what was approved."""
        if isinstance(value, dict):
            return MappingProxyType(
                {key: Gateway._immutable_copy(item) for key, item in value.items()}
            )
        if isinstance(value, (list, tuple)):
            return tuple(Gateway._immutable_copy(item) for item in value)
        return value

    def _denied(self, request: ToolCallRequest, error: str) -> ToolCallResponse:
        return ToolCallResponse(success=False, tool_name=request.tool_name, error=error)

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

        try:
            # Canonicalise once, and bind the request to that tree.
            # Before this, the sanitizer's decoded form was only ever what the
            # policy saw: the tool received the raw bytes, so "ls%20-la" was
            # authorised as "ls -la" and executed as something else entirely.
            request.arguments = SecuritySanitizer.sanitize_arguments(request.arguments)
        except ValueError:
            logger.warning(
                "Arguments for %s could not be canonicalised; denying", request.tool_name
            )
            return self._denied(request, "Arguments could not be canonicalised")

        evaluated_digest = self._arguments_digest(request.arguments)
        if evaluated_digest is UNDIGESTABLE:
            logger.warning(
                "Arguments for %s cannot be digested for the TOCTOU guard; denying",
                request.tool_name,
            )
            return self._denied(request, "Arguments could not be canonicalised")

        # Ensure token doesn't leak into logs/outputs
        if request.auth_token:
            self.redactor.register_secret(request.auth_token.get_secret_value())
        if self.kill_switch.is_active():
            return ToolCallResponse(
                success=False,
                tool_name=request.tool_name,
                error="Kill Switch is ACTIVE. System halted.",
            )

        # Item 2.5: a quarantined agent is refused here, before risk scoring and
        # policy, so its next denial cannot be counted (or used to escalate) and
        # no other agent is affected.
        if self.circuit_breaker.is_quarantined(agent_id):
            logger.warning("Tool call from quarantined agent refused before evaluation")
            return self._denied(
                request,
                f"Action '{request.tool_name}' refused: agent {agent_id} is quarantined "
                "by the circuit breaker.",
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

            # 3. The tree the policy matched on is the tree that runs. A rule set
            #    or scorer that reshaped the arguments while deciding has just
            #    made the decision meaningless; refuse rather than re-decide.
            if self._arguments_digest(request.arguments) != evaluated_digest:
                logger.error(
                    "Argument tree for %s changed between evaluation and execution; "
                    "refusing to execute",
                    request.tool_name,
                )
                self.circuit_breaker.record_denial(agent_id)
                raise PolicyViolationError(
                    f"Action '{request.tool_name}' denied: TOCTOU guard "
                    "(arguments changed during evaluation)."
                )

            evaluated_arguments = copy.deepcopy(dict(request.arguments))

            # 4. Restrictive Combination (DENY > REQUIRE_APPROVAL > ALLOW)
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
                return self._execute_tool(request, agent_id, self._immutable_copy(evaluated_arguments))

            elif final_action == ActionType.REQUIRE_APPROVAL:
                logger.info(f"Tool {request.tool_name} requires approval: {reason}")
                return self._handle_approval(request, reason, agent_id, evaluated_arguments)

            else:
                logger.warning(f"Tool {request.tool_name} denied: {reason}")
                self.circuit_breaker.record_denial(agent_id)
                raise PolicyViolationError(f"Action '{request.tool_name}' denied: {reason}")

        except (PolicyViolationError, ApprovalRequiredError, KillSwitchError) as e:
            return ToolCallResponse(success=False, tool_name=request.tool_name, error=str(e))
        except Exception as e:
            return self._generic_error(request.tool_name, e)

    def _secret_grant(self, tool_name: str, key_name: str) -> bool:
        """Ask the policy whether this tool may spend this vault key.

        An engine that cannot answer denies: a missing ``secret_grant`` is not a
        missing restriction. The gateway never decides grants itself -- that would
        put the allowlist on the same side of the boundary as the caller.
        """
        grant = getattr(self.policy_engine, "secret_grant", None)
        if grant is None:
            return False
        return bool(grant(tool_name, key_name))

    def _execute_tool(
        self, request: ToolCallRequest, agent_id: str, arguments: MappingProxyType
    ) -> ToolCallResponse:
        # Execute exactly the tree the policy evaluated. ``arguments`` is the
        # frozen copy taken after the digest check, so a mutator downstream of
        # the guard cannot slip a different command past it.
        args_to_execute = arguments
        if self.injector:
            try:
                # A secret written or rotated since startup is not redactable
                # until it is registered, and injection is the moment it can leak.
                self.redactor.sync_with_vault(self.vault_manager)
                args_to_execute = self.injector.inject_arguments(
                    arguments, tool_name=request.tool_name
                )
            except (ValueError, VaultError):
                # The reason stays out of the response: which name exists, and
                # whether it was denied or missing, is what a probe wants to learn.
                return ToolCallResponse(
                    success=False,
                    tool_name=request.tool_name,
                    error="Secret injection failed",
                )
        elif contains_secret_reference(arguments):
            # No vault means no expansion, and an unresolved ``{{secret:KEY}}`` is
            # not a value: running the call would execute a command with a secret
            # reference in it and report success. Same verdict as a refused grant,
            # so a keyless gateway is not a way to learn whether a name exists.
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
        self, request: ToolCallRequest, reason: str, agent_id: str, arguments
    ) -> ToolCallResponse:
        # The operator approves the canonical tree, and the same tree is what
        # executes: queuing the raw arguments would let the approved hash cover
        # bytes that never reach the tool.
        req_id = self.approval_manager.request_approval(
            tool_name=request.tool_name,
            arguments=arguments,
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
                        req_id, request.tool_name, arguments, agent_id
                    ):
                        logger.info(f"Request {req_id} approved and verified.")
                        return self._execute_tool(
                            request, agent_id, self._immutable_copy(arguments)
                        )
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
