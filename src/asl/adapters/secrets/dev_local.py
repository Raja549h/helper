"""Development secrets backend: a private file, in its own private directory.

Not a KMS and not pretending to be one -- but "dev only" is not a licence to
leave the signing key readable. Three properties, all enforced through
:mod:`asl.secure_fs`:

* the file lives in a ``0700`` directory of its own, **not** in the state
  directory next to the audit log. Anything that can read the audit trail (the
  report generator, the telemetry export, an agent that got a directory listing)
  used to be able to read the key that signs it, which turns tamper-evidence
  into tamper-endorsement.
* it is created ``O_WRONLY|O_CREAT|O_EXCL`` with mode ``0600`` (POSIX mode bits
  enforced, Windows hardened with a best-effort ``icacls`` grant) and replaced
  atomically, so a crash mid-write cannot leave the deployment without a key.
* the whole read-modify-write is under a cross-process lock, so two writers do
  not each publish a file that contains only their own secret.
"""

import os
from pathlib import Path

from asl.adapters.base import SecretsBackend
from asl.secure_fs import file_lock, write_private_file
from asl.state import get_state_dir

LEGACY_SECRETS_FILENAME = ".dev_secrets.env"
SECRETS_DIRNAME = "dev_secrets"
SECRETS_FILENAME = "secrets.env"


def _parse(text: str) -> dict[str, str]:
    secrets: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = line.strip().split("=", 1)
        secrets[key] = value
    return secrets


def _serialise(secrets: dict[str, str]) -> bytes:
    return "".join(f"{key}={value}\n" for key, value in sorted(secrets.items())).encode()


class DevLocalSecretsBackend(SecretsBackend):
    """File-based secrets backend for development and testing.

    Enterprise deployments replace this with a KMS/Vault backend; the interface
    is the same, the guarantees are not.
    """

    def __init__(self, state_dir: str | os.PathLike | None = None):
        base = Path(state_dir) if state_dir is not None else get_state_dir()
        self.secrets_dir = base / SECRETS_DIRNAME
        self.secrets_file = self.secrets_dir / SECRETS_FILENAME

    # -- reading -------------------------------------------------------------

    def _read(self) -> dict[str, str]:
        try:
            return _parse(self.secrets_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def get_secret_sync(self, tenant_id: str, secret_key: str) -> str | None:
        return self._read().get(f"{tenant_id}_{secret_key}")

    async def get_secret(self, tenant_id: str, secret_key: str) -> str | None:
        return self.get_secret_sync(tenant_id, secret_key)

    # -- writing -------------------------------------------------------------

    def set_secret_sync(self, tenant_id: str, secret_key: str, value: str) -> None:
        with file_lock(self.secrets_file):
            stored = self._read()
            stored[f"{tenant_id}_{secret_key}"] = value
            write_private_file(self.secrets_file, _serialise(stored))

    def delete_secret_sync(self, tenant_id: str, secret_key: str) -> bool:
        name = f"{tenant_id}_{secret_key}"
        with file_lock(self.secrets_file):
            stored = self._read()
            if name not in stored:
                return False
            del stored[name]
            write_private_file(self.secrets_file, _serialise(stored))
        return True
