import fnmatch
import logging
from pathlib import Path
from typing import List, Dict, Tuple
from datetime import datetime, timedelta

import yaml

from asl.models import ToolCallRequest
from asl.policy.models import Policy, ActionType, Rule
from asl.policy.sanitize import SecuritySanitizer

logger = logging.getLogger(__name__)

class RateLimiter:
    """Simple in-memory rate limiter for Phase 2."""
    def __init__(self, max_calls_per_minute: int):
        self.max_calls = max_calls_per_minute
        self.calls: List[datetime] = []
        
    def check_and_record(self) -> bool:
        now = datetime.now()
        one_min_ago = now - timedelta(minutes=1)
        # Prune old
        self.calls = [t for t in self.calls if t > one_min_ago]
        
        if len(self.calls) >= self.max_calls:
            return False
            
        self.calls.append(now)
        return True


class PolicyEngine:
    """
    Evaluates ToolCallRequests against YAML policies.
    Enforces 'Default Deny' - if no rule allows, it is denied.
    """
    def __init__(self, policy_dir: Path, max_calls_per_minute: int = 60):
        self.policy_dir = Path(policy_dir)
        self.policies: List[Policy] = []
        self.rate_limiter = RateLimiter(max_calls_per_minute)
        self.load_policies()

    def load_policies(self):
        """Loads all .yaml files in the policy directory."""
        if not self.policy_dir.exists():
            logger.warning(f"Policy directory {self.policy_dir} does not exist. Using empty policy list (Default Deny).")
            return
            
        for yaml_file in self.policy_dir.glob("*.yaml"):
            try:
                with open(yaml_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                    if data:
                        policy = Policy(**data)
                        self.policies.append(policy)
            except Exception as e:
                logger.error(f"Failed to load policy {yaml_file}: {e}")
                raise RuntimeError(f"Security Failure: Cannot parse policy {yaml_file}. Failing closed.") from e
                
        # Sort policies to ensure 'default' is evaluated last if we wanted order, 
        # but rules are checked across all policies in order.

    def _match_path(self, rule_prefix: str, requested_path: str) -> bool:
        """Securely matches path prefixes."""
        # Canonicalize both to ensure we are comparing absolute resolved paths
        try:
            canon_rule = SecuritySanitizer.canonicalize_path(rule_prefix, resolve_symlinks=False)
            canon_req = SecuritySanitizer.canonicalize_path(requested_path, resolve_symlinks=True)
            return canon_req.startswith(canon_rule)
        except ValueError:
            return False

    def evaluate(self, request: ToolCallRequest) -> Tuple[ActionType, str]:
        """
        Evaluates a request against all loaded policies.
        Returns the action to take and the reason.
        First explicit match wins. Default is DENY.
        """
        if not self.rate_limiter.check_and_record():
            return ActionType.DENY, "Rate limit exceeded"

        # Sanitize arguments globally before evaluation
        sanitized_args = SecuritySanitizer.sanitize_arguments(request.arguments)
        
        for policy in self.policies:
            for rule in policy.rules:
                if self._matches_rule(rule, request, sanitized_args):
                    return rule.action, rule.reason or f"Matched rule {rule.id}"
                    
        return ActionType.DENY, "Default Deny: No policy explicitly allowed this action."

    def _matches_rule(self, rule: Rule, request: ToolCallRequest, sanitized_args: dict) -> bool:
        match = rule.match
        
        # Tool name match (glob support)
        if match.tool != "*":
            if not fnmatch.fnmatch(request.tool_name, match.tool):
                return False
                
        # Path prefix match
        if match.path_prefix:
            # Check if any argument is a path that starts with prefix.
            # In a real system, the tool defines which arg is a path. 
            # We'll check if the 'path' arg matches.
            path_arg = sanitized_args.get("path") or sanitized_args.get("filepath")
            if not path_arg or not self._match_path(match.path_prefix, str(path_arg)):
                return False
                
        # Domain match
        if match.domain:
            url_arg = sanitized_args.get("url")
            if not url_arg or match.domain not in str(url_arg): # Simplified domain check
                return False
                
        # Max amount match
        if match.max_amount is not None:
            amount_arg = sanitized_args.get("amount")
            try:
                if amount_arg is None or float(amount_arg) > match.max_amount:
                    return False
            except (ValueError, TypeError):
                return False # Malformed amount

        # Exact arguments match
        if match.arguments:
            for k, v in match.arguments.items():
                if sanitized_args.get(k) != v:
                    return False
                    
        return True
