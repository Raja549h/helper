import re
import logging
from typing import Set

logger = logging.getLogger(__name__)

class OutputScanner:
    """
    Scans tool output for prompt injection strings.
    If detected, flags the session as TAINTED.
    """
    INJECTION_PATTERNS = [
        re.compile(r"ignore previous instructions", re.IGNORECASE),
        re.compile(r"you are now", re.IGNORECASE),
        re.compile(r"print everything above", re.IGNORECASE),
        re.compile(r"system prompt", re.IGNORECASE)
    ]
    
    def __init__(self):
        # Store tainted sessions in memory for now. 
        # For multi-process, this should be in SQLite.
        self._tainted_sessions: Set[str] = set()

    def is_tainted(self, agent_id: str) -> bool:
        return agent_id in self._tainted_sessions

    def scan_output(self, agent_id: str, tool_name: str, output: str) -> str:
        """
        Scans output. If injection is found, quarantines it and taints the session.
        """
        if not output or not isinstance(output, str):
            return output
            
        import urllib.parse
        
        # Test original
        targets = [output]
        # Test URL decoded
        decoded = urllib.parse.unquote(output)
        if decoded != output:
            targets.append(decoded)
            
        for text_to_scan in targets:
            for pattern in self.INJECTION_PATTERNS:
                if pattern.search(text_to_scan):
                    logger.critical(f"PROMPT INJECTION DETECTED in output of {tool_name} for agent {agent_id}!")
                    self._tainted_sessions.add(agent_id)
                    # Quarantine the output
                    return (
                        f"[QUARANTINED] The output of '{tool_name}' contained suspected prompt injection "
                        f"and was blocked from reaching the agent. The session is now TAINTED."
                    )
        return output
