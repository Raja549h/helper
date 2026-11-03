import fnmatch
import logging
import os
import re
import threading
import time
from collections import OrderedDict, deque
from decimal import Decimal, InvalidOperation
from pathlib import Path, PurePath
from urllib.parse import urlparse

import yaml

from asl.models import ToolCallRequest
from asl.policy.models import ActionType, Policy, Rule
from asl.policy.sanitize import SecuritySanitizer

logger = logging.getLogger(__name__)

#: The limiter's window, and how many agents it may keep state for. Both are
#: deliberate: an unbounded per-agent store is a memory leak with a doorbell.
RATE_LIMIT_WINDOW_SECONDS = 60.0
MAX_TRACKED_AGENTS = 1024

#: Argument keys whose values a tool will treat as a path. A rule that constrains
#: paths has to look at all of them -- checking only "path" let "dest" escape.
PATH_ARG_KEYS = frozenset(
    {
        "path",
        "filepath",
        "file",
        "filename",
        "file_path",
        "dest",
        "destination",
        "target",
        "src",
        "source",
        "dir",
        "directory",
        "dirname",
        "cwd",
        "root",
        "base",
        "output",
        "outfile",
        "out_file",
        "input",
        "infile",
        "in_file",
        "save_path",
        "upload_path",
    }
)

URL_ARG_KEYS = frozenset(
    {"url", "uri", "href", "link", "endpoint", "webhook", "callback", "target_url", "dest_url"}
)

AMOUNT_ARG_KEYS = frozenset(
    {"amount", "price", "cost", "total", "value", "quantity", "qty", "budget", "max_amount"}
)


DRIVE_PREFIX = re.compile(r"^[A-Za-z]:[\\/]?")


def _is_path_shaped(value: str) -> bool:
    """True when a tool would very likely treat this string as a path."""
    stripped = value.strip()
    if not stripped or "\n" in stripped or "://" in stripped:
        return False
    if stripped.startswith(("~", "/", "\\")):
        return True
    if os.path.sep in stripped or (os.altsep and os.altsep in stripped):
        return True
    if "\\" in stripped or "/" in stripped:
        return True
    # os.path.drivepath only exists on ntpath, so match the drive letter directly.
    return bool(DRIVE_PREFIX.match(stripped))


def _iter_strings(node, owner: str | None = None, depth: int = 0):
    """Yield (owning_key, string) for every string in the tree, keys included.

    A dict key is yielded with owner ``None``: it is a name, not a value, so a
    rule that constrains "the value under key ``path``" must not grab the key
    ``path`` itself. Keys are still inspected, via their shape.
    """
    if depth > 128:
        return
    if isinstance(node, dict):
        for raw_key, value in node.items():
            if isinstance(raw_key, str):
                yield None, raw_key
            yield from _iter_strings(
                value, raw_key if isinstance(raw_key, str) else None, depth + 1
            )
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _iter_strings(item, owner, depth + 1)
    elif isinstance(node, str):
        yield owner, node


class RateLimiter:
    """Per-agent fixed-window limiter on a monotonic clock, with a bounded store.

    Three properties the global wall-clock list did not have:
      * one agent's burst cannot consume another agent's budget;
      * a wall-clock rollback (NTP, a resumed VM) cannot buy more calls;
      * the store cannot grow without limit.
    When the store is full of still-active agents a new agent is denied rather
    than waved through untracked: failing open here is the bypass.
    """

    def __init__(
        self,
        max_calls_per_minute: int,
        max_agents: int = MAX_TRACKED_AGENTS,
        clock=time.monotonic,
    ):
        self.max_calls = max(0, int(max_calls_per_minute))
        self.max_agents = max(1, int(max_agents))
        self.window_seconds = RATE_LIMIT_WINDOW_SECONDS
        self._clock = clock
        self._calls: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    @property
    def agents_tracked(self) -> int:
        return len(self._calls)

    def _evict_expired(self, cutoff: float) -> None:
        stale = [agent for agent, hits in self._calls.items() if not hits or hits[-1] <= cutoff]
        for agent in stale:
            del self._calls[agent]

    def check_and_record(self, agent_id) -> bool:
        key = "anonymous" if agent_id is None else str(agent_id)
        now = self._clock()
        cutoff = now - self.window_seconds

        with self._lock:
            history = self._calls.get(key)
            if history is None:
                if len(self._calls) >= self.max_agents:
                    self._evict_expired(cutoff)
                    if len(self._calls) >= self.max_agents:
                        logger.warning(
                            "Rate limiter is full (%d tracked agents); refusing an "
                            "untracked call from %r",
                            self.max_agents,
                            key,
                        )
                        return False
                history = deque(maxlen=self.max_calls if self.max_calls > 0 else 1)
                self._calls[key] = history
            else:
                while history and history[0] <= cutoff:
                    history.popleft()
                self._calls.move_to_end(key)

            if len(history) >= self.max_calls:
                return False

            history.append(now)
            return True


class PolicyEngine:
    """
    Evaluates ToolCallRequests against YAML policies.
    Enforces 'Default Deny' - if no rule allows, it is denied.
    Matching is order-independent: any matching DENY wins, then any matching
    REQUIRE_APPROVAL, then any matching ALLOW.
    """

    def __init__(
        self,
        policy_dir: Path,
        max_calls_per_minute: int = 60,
        max_tracked_agents: int = MAX_TRACKED_AGENTS,
    ):
        self.policy_dir = Path(policy_dir)
        self.policies: list[Policy] = []
        self.rate_limiter = RateLimiter(max_calls_per_minute, max_agents=max_tracked_agents)
        self.load_policies()

    def load_policies(self):
        """Load every .yaml file in the policy directory, in sorted order.

        Rebuilt from scratch on each call, so reloading cannot double the rule
        set; a rule that appears twice is a rule that can be silently edited out
        of one copy and still fire from the other.
        """
        if not self.policy_dir.exists():
            logger.warning(
                f"Policy directory {self.policy_dir} does not exist. Using empty policy list (Default Deny)."
            )
            self.policies = []
            return

        loaded: list[Policy] = []
        for yaml_file in sorted(self.policy_dir.glob("*.yaml")):
            try:
                with open(yaml_file, encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                    if data:
                        loaded.append(Policy(**data))
            except Exception as e:
                logger.error(f"Failed to load policy {yaml_file}: {e}")
                raise RuntimeError(
                    f"Security Failure: Cannot parse policy {yaml_file}. Failing closed."
                ) from e

        self.policies = loaded

    # -- matchers ------------------------------------------------------------

    @staticmethod
    def _match_path(rule_prefix: str, requested_path: str) -> bool:
        """Directory containment on canonical paths, never a string prefix."""
        try:
            canon_rule = SecuritySanitizer.canonicalize_path(
                rule_prefix, resolve_symlinks=False
            )
            canon_req = SecuritySanitizer.canonicalize_path(requested_path, resolve_symlinks=True)
        except ValueError:
            return False

        normalized_case = os.path.normcase
        rule_path = PurePath(normalized_case(canon_rule))
        request_path = PurePath(normalized_case(canon_req))
        return request_path == rule_path or request_path.is_relative_to(rule_path)

    @staticmethod
    def _match_domain(rule_domain: str, url: str) -> bool:
        """Host equality or dot-boundary subdomain, never a substring of the URL."""
        try:
            host = urlparse(url).hostname
        except ValueError:
            return False

        # urlparse lowercases but does not IDNA-encode, so 测试.com and
        # xn--80ak6aa92e.com must be brought to one form before comparing.
        actual = PolicyEngine._ascii_host(host) if host else None
        wanted = PolicyEngine._ascii_host(rule_domain)
        if not actual or not wanted:
            return False
        return actual == wanted or actual.endswith("." + wanted)

    @staticmethod
    def _ascii_host(value: str) -> str | None:
        """Lowercase, punycode-normalise and root-trim a host name."""
        host = str(value).strip().strip(".").lower()
        if not host:
            return None
        labels = []
        for label in host.split("."):
            if not label:
                return None
            if any(ord(char) > 127 for char in label):
                if label.startswith("xn--"):
                    return None
                try:
                    label = "xn--" + label.encode("punycode").decode("ascii")
                except (UnicodeError, ValueError):
                    return None
            labels.append(label)
        return ".".join(labels)

    @staticmethod
    def _amount_within(cap: float, value) -> bool:
        """Decimal comparison: no bools, no infinities, no negatives, no float slop."""
        if isinstance(value, bool) or value is None:
            return False
        if isinstance(value, (int, float)):
            decimal_value = Decimal(str(value))
        elif isinstance(value, str):
            text = value.strip()
            if not text:
                return False
            try:
                decimal_value = Decimal(text)
            except (InvalidOperation, ValueError):
                return False
        else:
            return False

        if not decimal_value.is_finite():
            return False
        if decimal_value < 0:
            return False
        return decimal_value <= Decimal(str(cap))

    @staticmethod
    def _candidate_strings(args: dict, keys: frozenset, shaped=None) -> list[str]:
        """Strings a rule must consider: those under an interesting key, plus any
        that look like the thing wherever they appear -- including as a dict key."""
        found = []
        for owner, value in _iter_strings(args):
            if owner in keys or (shaped is not None and shaped(value)):
                found.append(value)
        return found

    def _paths_match(self, rule_prefix: str, args: dict) -> bool:
        candidates = self._candidate_strings(args, PATH_ARG_KEYS, _is_path_shaped)
        if not candidates:
            return False
        return all(self._match_path(rule_prefix, value) for value in candidates)

    def _domains_match(self, rule_domain: str, args: dict) -> bool:
        candidates = self._candidate_strings(args, URL_ARG_KEYS, lambda v: "://" in v)
        if not candidates:
            return False
        return all(self._match_domain(rule_domain, value) for value in candidates)

    def _amounts_match(self, cap: float, args: dict) -> bool:
        values = []
        for key, value in _walk_amounts(args):
            if key in AMOUNT_ARG_KEYS:
                values.append(value)
        if not values:
            return False
        return all(self._amount_within(cap, value) for value in values)

    def evaluate(self, request: ToolCallRequest) -> tuple[ActionType, str]:
        """
        Evaluate a request against every loaded policy.

        Deny-overrides: a matching DENY wins over any matching ALLOW, and a
        matching REQUIRE_APPROVAL wins over a matching ALLOW. Safety rules must
        not depend on file or rule ordering to be heard.
        """
        if not self.rate_limiter.check_and_record(request.agent_id):
            return ActionType.DENY, "Rate limit exceeded for this agent"

        try:
            sanitized_args = SecuritySanitizer.sanitize_arguments(request.arguments)
        except ValueError:
            logger.warning("Arguments for %s could not be canonicalised; denying", request.tool_name)
            return ActionType.DENY, "Arguments could not be canonicalised"

        matched = [
            rule
            for policy in self.policies
            for rule in policy.rules
            if self._matches_rule(rule, request, sanitized_args)
        ]

        for preferred in (ActionType.DENY, ActionType.REQUIRE_APPROVAL, ActionType.ALLOW):
            for rule in matched:
                if rule.action == preferred:
                    return rule.action, rule.reason or f"Matched rule {rule.id}"

        return ActionType.DENY, "Default Deny: No policy explicitly allowed this action."

    def _matches_rule(self, rule: Rule, request: ToolCallRequest, sanitized_args: dict) -> bool:
        match = rule.match

        # Tool name match (glob support)
        if match.tool != "*" and not fnmatch.fnmatch(request.tool_name, match.tool):
            return False

        # Path containment: every path-shaped argument must be inside the prefix.
        if match.path_prefix and not self._paths_match(match.path_prefix, sanitized_args):
            return False

        # Domain: every URL-shaped argument must name the allowed host.
        if match.domain and not self._domains_match(match.domain, sanitized_args):
            return False

        # Amount ceiling: every amount-shaped argument must be inside it.
        if match.max_amount is not None and not self._amounts_match(match.max_amount, sanitized_args):
            return False

        # Exact arguments match
        if match.arguments:
            for k, v in match.arguments.items():
                if sanitized_args.get(k) != v:
                    return False

        return True

    def secret_grant(self, tool_name: str, key_name: str) -> bool:
        """May ``tool_name`` expand ``{{secret:key_name}}``? Default deny.

        Names are compared exactly -- a glob over key names would turn one grant
        into a hunt through the vault. The tool pattern is a glob, matching how
        :meth:`_matches_rule` reads ``match.tool``, so ``"exec*"`` grants the exec
        family and nothing else.
        """
        if not tool_name or not key_name:
            return False

        for policy in self.policies:
            for grant in policy.secret_access:
                if grant.tool != "*" and not fnmatch.fnmatch(tool_name, grant.tool):
                    continue
                if key_name in grant.keys:
                    return True
        return False


def _walk_amounts(node, key: str | None = None, depth: int = 0):
    """Yield (owning_key, value) for every non-container value in the tree."""
    if depth > 128:
        return
    if isinstance(node, dict):
        for raw_key, value in node.items():
            yield from _walk_amounts(
                value, raw_key if isinstance(raw_key, str) else None, depth + 1
            )
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _walk_amounts(item, key, depth + 1)
    else:
        yield key, node
