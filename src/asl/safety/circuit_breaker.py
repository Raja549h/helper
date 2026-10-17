import threading
from typing import Dict
from datetime import datetime, timedelta

from asl.safety.kill_switch import KillSwitch

class CircuitBreaker:
    """
    Monitors for dangerous patterns and automatically trips the Kill Switch.
    For Phase 4, tracks consecutive denied requests per agent.
    """
    def __init__(self, kill_switch: KillSwitch, max_consecutive_failures: int = 5):
        self.kill_switch = kill_switch
        self.max_failures = max_consecutive_failures
        
        # Track consecutive failures per agent: {agent_id: (count, last_time)}
        self._failures: Dict[str, tuple[int, datetime]] = {}
        self._lock = threading.Lock()

    def record_success(self, agent_id: str):
        """Reset consecutive failures on a successful allowed call."""
        with self._lock:
            if agent_id in self._failures:
                del self._failures[agent_id]

    def record_denial(self, agent_id: str):
        """Record a policy denial. Trip if threshold reached."""
        with self._lock:
            now = datetime.now()
            count, last_time = self._failures.get(agent_id, (0, now))
            
            # Reset if it's been more than 5 minutes since last failure
            if now - last_time > timedelta(minutes=5):
                count = 0
                
            count += 1
            self._failures[agent_id] = (count, now)
            
            if count >= self.max_failures:
                # Trip the breaker
                self.kill_switch.activate(reason=f"Circuit Breaker tripped: Agent {agent_id} reached {count} consecutive failures.")
                # We don't reset the count here; if deactivated manually, it needs manual reset or time expiration
