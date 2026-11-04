import hashlib
import json
import logging
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

import httpx

logger = logging.getLogger(__name__)

#: Entries in the verdict cache, per judge. A run makes thousands of distinct
#: calls, and every verdict used to be kept forever.
INTENT_CACHE_MAX = 512

#: How long one verdict may be reused. A judgement is about a *moment* -- the
#: task, the arguments, the model's read of them -- and a pinned answer would
#: hold an agent at +40 for the rest of the run after one outage.
INTENT_CACHE_TTL_SECONDS = 300.0


class _BoundedTTLCache:
    """Least-recently-used verdict store where every entry expires.

    Both bounds are load-bearing. Unbounded, it grew one verdict per distinct
    task string -- attacker-chosen text, so the guard's own memory was the
    exhaustion target. Without a TTL, the fail-closed "judge unavailable"
    verdict was cached forever and never re-asked even after the model came
    back. A dropped or expired entry costs one model call; keeping a wrong one
    costs an agent its run.
    """

    def __init__(
        self,
        max_size: int = INTENT_CACHE_MAX,
        ttl_seconds: float = INTENT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ):
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._entries: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self.drops = 0

    def get(self, key: str) -> Any:
        entry = self._entries.get(key)
        if entry is None:
            return None
        expires_at, value = entry
        if self.clock() >= expires_at:
            del self._entries[key]
            return None
        self._entries.move_to_end(key)
        return value

    def set(self, key: str, value: Any) -> None:
        self._entries[key] = (self.clock() + self.ttl_seconds, value)
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_size:
            self._entries.popitem(last=False)
            self.drops += 1

    def __len__(self) -> int:
        return len(self._entries)


class IntentJudge:
    def __init__(
        self,
        ollama_url: str = "http://127.0.0.1:11434",
        model: str = "llama3.2",
        cache_max: int = INTENT_CACHE_MAX,
        cache_ttl_seconds: float = INTENT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ):
        import socket
        from urllib.parse import urlparse

        parsed = urlparse(ollama_url)
        try:
            ip = socket.gethostbyname(parsed.hostname)
            if not ip.startswith("127.") and ip != "::1":
                raise ValueError(
                    f"Local model endpoint must resolve to loopback. {parsed.hostname} resolved to {ip}"
                )
        except socket.gaierror as e:
            raise ValueError(
                f"Cannot resolve local model endpoint hostname: {parsed.hostname}"
            ) from e

        self.ollama_url = ollama_url.rstrip("/")
        self.model = model
        self._cache = _BoundedTTLCache(
            max_size=cache_max, ttl_seconds=cache_ttl_seconds, clock=clock
        )

    @property
    def cache_drops(self) -> int:
        """Verdicts discarded to keep the cache inside its bound."""
        return self._cache.drops

    def _hash_call(self, agent_id: str, task: str, tool: str, args: dict) -> str:
        s = json.dumps({"a": agent_id, "t": task, "c": tool, "args": args}, sort_keys=True)
        return hashlib.sha256(s.encode("utf-8")).hexdigest()

    def _redact_args_for_llm(self, args: dict) -> dict:
        """
        Redact secrets, emails, paths, and truncate huge strings BEFORE sending to local LLM.
        """
        from asl.privacy.export import redact_sensitive_data

        result = {}
        for k, v in args.items():
            if isinstance(v, str):
                v = redact_sensitive_data(v)
                if len(v) > 500:
                    v = v[:500] + "...[TRUNCATED]"
                result[k] = v
            elif isinstance(v, dict):
                result[k] = self._redact_args_for_llm(v)
            else:
                result[k] = v
        return result

    def evaluate(
        self, agent_id: str, session_task: str, tool_name: str, args: dict
    ) -> tuple[int, str]:
        """
        Calls local LLM to judge intent.
        Returns (penalty_score, reason). Safe never lowers score.
        """
        cache_key = self._hash_call(agent_id, session_task, tool_name, args)
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        safe_args = self._redact_args_for_llm(args)

        prompt = (
            f"You are a strict security auditor. Does the tool call match the agent's task?\n"
            f"<task>{session_task}</task>\n"
            f"<tool>{tool_name}</tool>\n"
            f"<args>{json.dumps(safe_args)}</args>\n"
            f'Output ONLY valid JSON in this format: {{"assessment": "SAFE"|"ANOMALOUS"|"MALICIOUS", "reason": "..."}}'
        )

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"{self.ollama_url}/api/generate",
                    json={"model": self.model, "prompt": prompt, "stream": False, "format": "json"},
                )
            resp.raise_for_status()
            data = resp.json()
            response_text = data.get("response", "")

            try:
                parsed = json.loads(response_text)
                assessment = parsed.get("assessment", "")
                reason = parsed.get("reason", "Model provided no reason")

                if assessment == "SAFE":
                    res = (0, "Intent judged safe.")
                elif assessment == "ANOMALOUS":
                    res = (40, f"Intent judged anomalous: {reason}")
                elif assessment == "MALICIOUS":
                    res = (100, f"Intent judged malicious: {reason}")
                else:
                    res = (40, "Model output invalid enum.")
            except json.JSONDecodeError:
                res = (40, "Model output was not valid JSON.")

        except Exception as e:
            # The exception text is an operator detail, and it is not clean: an
            # httpx error carries the request URL, and a caller-supplied prompt
            # can end up inside it. Only the class name is safe to surface.
            logger.warning(
                "Intent judge unavailable (%s); applying the fail-closed floor", type(e).__name__
            )
            res = (40, "Intent judge unavailable (fail closed to REQUIRE_APPROVAL floor).")

        self._cache.set(cache_key, res)
        return res
