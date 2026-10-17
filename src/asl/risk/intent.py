import httpx
import json
import logging
import hashlib
from typing import Dict, Any, Tuple

logger = logging.getLogger(__name__)

class IntentJudge:
    def __init__(self, ollama_url: str = "http://127.0.0.1:11434", model: str = "llama3.2"):
        from urllib.parse import urlparse
        import socket
        parsed = urlparse(ollama_url)
        try:
            ip = socket.gethostbyname(parsed.hostname)
            if not ip.startswith("127.") and ip != "::1":
                raise ValueError(f"Local model endpoint must resolve to loopback. {parsed.hostname} resolved to {ip}")
        except socket.gaierror:
            raise ValueError(f"Cannot resolve local model endpoint hostname: {parsed.hostname}")
            
        self.ollama_url = ollama_url.rstrip("/")
        self.model = model
        self._cache: Dict[str, Tuple[int, str]] = {}

    def _hash_call(self, agent_id: str, task: str, tool: str, args: dict) -> str:
        s = json.dumps({"a": agent_id, "t": task, "c": tool, "args": args}, sort_keys=True)
        return hashlib.sha256(s.encode('utf-8')).hexdigest()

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

    def evaluate(self, agent_id: str, session_task: str, tool_name: str, args: dict) -> Tuple[int, str]:
        """
        Calls local LLM to judge intent.
        Returns (penalty_score, reason). Safe never lowers score.
        """
        cache_key = self._hash_call(agent_id, session_task, tool_name, args)
        if cache_key in self._cache:
            return self._cache[cache_key]

        safe_args = self._redact_args_for_llm(args)
        
        prompt = (
            f"You are a strict security auditor. Does the tool call match the agent's task?\n"
            f"<task>{session_task}</task>\n"
            f"<tool>{tool_name}</tool>\n"
            f"<args>{json.dumps(safe_args)}</args>\n"
            f"Output ONLY valid JSON in this format: {{\"assessment\": \"SAFE\"|\"ANOMALOUS\"|\"MALICIOUS\", \"reason\": \"...\"}}"
        )

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"{self.ollama_url}/api/generate",
                    json={
                        "model": self.model,
                        "prompt": prompt,
                        "stream": False,
                        "format": "json"
                    }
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
            logger.warning(f"Intent judge unavailable/timeout: {e}")
            res = (40, "Intent judge unavailable (fail closed to REQUIRE_APPROVAL floor).")

        self._cache[cache_key] = res
        return res
