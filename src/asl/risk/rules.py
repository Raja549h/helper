from typing import Dict, Any, Tuple, List
import re

DANGEROUS_COMMANDS = {"rm", "mkfs", "dd", "wget", "curl", "nc", "netcat", "bash", "sh", "eval", "exec"}
DANGEROUS_FLAGS = {"-rf", "-f"}

def evaluate_rules(tool_name: str, parsed_args: Dict[str, Any]) -> Tuple[int, List[str]]:
    """
    Evaluates fast deterministic rules.
    Returns (score_penalty, list_of_reasons)
    """
    score = 0
    reasons = []

    # Check parsed shell commands
    for key, val in parsed_args.items():
        if key.endswith("_malformed") and val is True:
            score += 40
            reasons.append("Malformed shell command detected (possible evasion).")
            continue
            
        if key.endswith("_tokens") and isinstance(val, list):
            tokens = set(val)
            # Find dangerous binaries
            found_cmds = tokens.intersection(DANGEROUS_COMMANDS)
            if found_cmds:
                score += 50
                reasons.append(f"Dangerous command invoked: {found_cmds}")
            # Find dangerous flags in combination with rm (simplistic heuristic)
            if "rm" in tokens and any(f in tokens for f in DANGEROUS_FLAGS):
                score += 100 # Immediate High Risk
                reasons.append("Recursive/forced deletion detected.")

    # Generic argument string checks (e.g., path traversal that bypassed basic canonicalization somehow, or evaluating code)
    for v in parsed_args.values():
        if isinstance(v, str):
            if "__import__" in v or "eval(" in v:
                score += 80
                reasons.append("Python code execution patterns detected.")
                
    return min(score, 100), reasons
