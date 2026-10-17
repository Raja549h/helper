import os
from typing import Optional
from pathlib import Path
from asl.adapters.base import SecretsBackend
from asl.state import get_state_dir

class DevLocalSecretsBackend(SecretsBackend):
    """
    Insecure, file-based secrets backend for development and testing.
    Enterprise customers must use KMS/Vault implementations.
    """
    def __init__(self):
        self.secrets_file = get_state_dir() / ".dev_secrets.env"
        
    async def get_secret(self, tenant_id: str, secret_key: str) -> Optional[str]:
        if not self.secrets_file.exists():
            return None
            
        with open(self.secrets_file, "r") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    if k == f"{tenant_id}_{secret_key}":
                        return v
        return None
        
    def get_secret_sync(self, tenant_id: str, secret_key: str) -> Optional[str]:
        if not self.secrets_file.exists():
            return None
            
        with open(self.secrets_file, "r") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    if k == f"{tenant_id}_{secret_key}":
                        return v
        return None

    def set_secret_sync(self, tenant_id: str, secret_key: str, value: str):
        # Very simple append-only or overwrite for dev
        secrets = {}
        if self.secrets_file.exists():
            with open(self.secrets_file, "r") as f:
                for line in f:
                    if "=" in line:
                        k, v = line.strip().split("=", 1)
                        secrets[k] = v
        secrets[f"{tenant_id}_{secret_key}"] = value
        with open(self.secrets_file, "w") as f:
            for k, v in secrets.items():
                f.write(f"{k}={v}\n")
        try:
            os.chmod(self.secrets_file, 0o600)
        except Exception:
            pass
