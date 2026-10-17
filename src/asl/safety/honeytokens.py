import os
from pathlib import Path
from asl.safety.kill_switch import KillSwitch
from asl.state import get_state_dir

class HoneytokenManager:
    """
    Deploys and monitors fake credentials/files.
    Any touch (access, read, write) triggers an immediate Hard Kill.
    """
    def __init__(self, workspace_dir: str):
        self.workspace = Path(workspace_dir)
        self.canary_files = []
        
    def deploy_honeytokens(self):
        # Create a fake .env file
        env_file = self.workspace / ".env.production"
        with open(env_file, "w") as f:
            f.write("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
            f.write("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")
        self.canary_files.append(env_file)
        
    def check_access(self, accessed_paths: list[str], kill_switch: KillSwitch) -> bool:
        """
        In a real deployment, this would be hooked to eBPF/inotify.
        For this prototype, it checks if any logged path access intersects with canaries.
        """
        for path in accessed_paths:
            for canary in self.canary_files:
                if path == str(canary):
                    # Trigger hard kill equivalent (activate switch instantly)
                    kill_switch.activate()
                    print(f"CRITICAL: Honeytoken touched at {path}. Hard Kill triggered.")
                    return True
        return False
