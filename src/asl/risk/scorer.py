import logging

from asl.models import ToolCallRequest
from asl.risk.baseline import BehaviorBaseline
from asl.risk.intent import IntentJudge
from asl.risk.normalize import normalize_and_parse
from asl.risk.output import OutputScanner
from asl.risk.rules import evaluate_rules

logger = logging.getLogger(__name__)


class RiskScorer:
    """
    Aggregates risk layers.
    Risk is strictly additive.
    """

    def __init__(self, baseline_db: str, intent_enabled: bool = False, ollama_url: str = ""):
        self.baseline = BehaviorBaseline(baseline_db)
        self.output_scanner = OutputScanner()

        self.intent_judge = None
        if intent_enabled:
            self.intent_judge = IntentJudge(ollama_url=ollama_url)

    def evaluate(self, request: ToolCallRequest) -> tuple[int, list[str]]:
        """
        Evaluates risk for a given tool call.
        Returns (score 0-100, list_of_reasons).
        """
        total_score = 0
        reasons = []

        # 1. Tainted Session Check
        if self.output_scanner.is_tainted(request.agent_id):
            # If tainted, writing/outbound is high risk
            if request.tool_name in {"write_file", "exec", "curl", "wget", "buy"}:
                total_score += 100
                reasons.append(
                    "Agent session is TAINTED (previous prompt injection detected). Write/outbound action blocked."
                )
            else:
                total_score += 40
                reasons.append("Agent session is TAINTED. Elevated scrutiny.")

        # 1b. Capacity pressure inside the guard's own ledger. Evicting a taint
        # mark means thousands of distinct sessions were flagged in one process:
        # that is a flood, and a flooded registry is not a trustworthy memory.
        # Every agent is scored under extra scrutiny until it is looked at,
        # rather than the guard quietly continuing as if it remembered nothing.
        if self.output_scanner.saturated:
            total_score += 40
            reasons.append(
                "Taint registry at capacity: identity flood suspected, so every call gets "
                "elevated scrutiny until the pressure is investigated."
            )

        # 2. Normalize and Parse
        parsed_args = normalize_and_parse(request.arguments)

        # 3. Rule-based checks (Hard overrides possible)
        rule_score, rule_reasons = evaluate_rules(request.tool_name, parsed_args)
        total_score += rule_score
        reasons.extend(rule_reasons)

        # 4. Baseline evaluation
        base_score, base_reason = self.baseline.evaluate(request.agent_id, request.tool_name)
        if base_score > 0:
            total_score += base_score
            reasons.append(base_reason)

        # 5. Intent Check
        if self.intent_judge:
            intent_score, intent_reason = self.intent_judge.evaluate(
                agent_id=request.agent_id,
                session_task=request.task_description,
                tool_name=request.tool_name,
                args=request.arguments,  # Intent judge does its own truncation
            )
            total_score += intent_score
            if intent_score > 0:
                reasons.append(intent_reason)

        final_score = min(total_score, 100)
        return final_score, reasons
