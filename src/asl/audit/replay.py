import os
import json
from pathlib import Path
from datetime import datetime

from asl.config import get_config
from asl.approval.display import TerminalSanitizer

def replay_session(agent_id: str, log_path: str = None):
    """
    Reads the log and prints a chronological replay of what a specific agent did.
    """
    if not log_path:
        config = get_config()
        log_path = getattr(config, 'audit_log_path', os.path.join(os.getcwd(), 'asl_audit.jsonl'))
        
    path = Path(log_path)
    if not path.exists():
        print(f"Log file {log_path} does not exist.")
        return
        
    print(f"--- Replay for Agent: {agent_id} ---")
    
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            if not line.strip():
                continue
            
            try:
                entry = json.loads(line)
                data = entry.get("data", {})
                details = data.get("details", {})
                
                # Check if this event relates to the agent
                if details.get("agent") != agent_id and details.get("agent_id") != agent_id:
                    continue
                    
                ts = datetime.fromtimestamp(data.get("timestamp", 0)).strftime('%Y-%m-%d %H:%M:%S')
                event = data.get("event")
                
                print(f"[{ts}] EVENT: {event}")
                if "tool" in details:
                    print(f"  Tool: {TerminalSanitizer.sanitize(details['tool'])}")
                if "reason" in details:
                    print(f"  Reason: {TerminalSanitizer.sanitize(str(details['reason']))}")
                if "new_status" in details:
                    print(f"  New Status: {details['new_status']} (by {details.get('approver', 'unknown')})")
                    
            except Exception as e:
                print(f"Error parsing line: {e}")
                
    print("--- End of Replay ---")
