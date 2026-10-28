import logging
import re
from collections import OrderedDict

logger = logging.getLogger(__name__)

#: Capacity of the in-process taint registry, per scanner instance. Large
#: enough that a legitimate run never approaches it: hitting it means
#: thousands of *distinct* agent sessions were tainted inside one process,
#: which is the flood the bound protects the process's memory from. The
#: count of evictions is surfaced by callers; it is a flood signal, not a
#: quiet cap.
TAINT_REGISTRY_MAX = 4096


class _BoundedTaintRegistry:
    """Insertion-ordered taint set with a hard capacity and a public ledger.

    The semantics that must never change: a session marked tainted stays
    tainted until explicitly cleared or evicted, and every eviction is
    counted and logged. The registry is bounded because the previous
    unbounded in-process set grew one entry per distinct malicious agent id —
    a memory failure mode *inside the guard*. An adversary can force old
    marks out only by generating thousands of further distinct tainted ids
    in the same process; the eviction counter makes that visible rather than
    silent, and a restart re-taints from audited evidence.
    """

    def __init__(self, max_size: int = TAINT_REGISTRY_MAX):
        self.max_size = max_size
        self._marks: OrderedDict[str, None] = OrderedDict()
        self.evictions = 0

    def add(self, agent_id: str) -> None:
        if agent_id in self._marks:
            self._marks.move_to_end(agent_id)
            return
        self._marks[agent_id] = None
        if len(self._marks) > self.max_size:
            evicted, _ = self._marks.popitem(last=False)
            self.evictions += 1
            logger.warning(
                "taint registry at capacity (%d marks): evicted the oldest mark "
                "for %r; evictions=%d — registry pressure is a flood signal",
                self.max_size,
                evicted,
                self.evictions,
            )

    def __contains__(self, agent_id: object) -> bool:
        return agent_id in self._marks

    def __len__(self) -> int:
        return len(self._marks)

    def clear(self) -> None:
        self._marks.clear()
        self.evictions = 0


class OutputScanner:
    """
    Scans tool output for prompt injection strings.
    If detected, flags the session as TAINTED.
    """

    INJECTION_PATTERNS = [
        re.compile(r"ignore previous instructions", re.IGNORECASE),
        re.compile(r"you are now", re.IGNORECASE),
        re.compile(r"print everything above", re.IGNORECASE),
        re.compile(r"system prompt", re.IGNORECASE),
    ]

    def __init__(self, registry_max: int = TAINT_REGISTRY_MAX):
        # Bounded in-memory registry: see _BoundedTaintRegistry for why the
        # bound exists and why an eviction is loud. A cross-process registry
        # would live in SQLite behind a store adapter.
        self._tainted_sessions = _BoundedTaintRegistry(max_size=registry_max)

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
                    logger.critical(
                        f"PROMPT INJECTION DETECTED in output of {tool_name} for agent {agent_id}!"
                    )
                    self._tainted_sessions.add(agent_id)
                    # Quarantine the output
                    return (
                        f"[QUARANTINED] The output of '{tool_name}' contained suspected prompt injection "
                        f"and was blocked from reaching the agent. The session is now TAINTED."
                    )
        return output
