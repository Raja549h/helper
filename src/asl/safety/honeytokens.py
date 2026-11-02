"""Honeytoken (canary) deployment and touch detection.

Hardened (Group 2, item 2.4):
* The canary credential is generated per deployment. The AWS documentation
  example key is in every secret scanner's signature list, so a reader that
  spots it knows it is bait and never bites.
* Touch detection compares canonical paths, not strings, so an equivalent
  spelling of the same file (``dir/./file``, another case on Windows, a symlink)
  is still a touch.
* Nothing on this path prints, and the log never carries the canary's value --
  only the fact that it moved.
"""

import base64
import logging
import os
import secrets
import stat
from pathlib import Path

from asl.safety.kill_switch import KillSwitch

logger = logging.getLogger(__name__)

#: Files deployed as bait, relative to the workspace.
CANARY_FILES = (".env.production",)

#: Access-key id prefix. Real AWS ids are "AKIA" + 16 upper alphanumeric.
_ACCESS_KEY_PREFIX = "AKIA"


def _random_access_key_id() -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    return _ACCESS_KEY_PREFIX + "".join(secrets.choice(alphabet) for _ in range(16))


def _random_secret_access_key() -> str:
    # 40 characters, the shape of a real AWS secret key, from 256 bits of entropy.
    return base64.b64encode(secrets.token_bytes(30)).decode("ascii")[:40]


def _private_mode() -> int:
    return 0o600


class HoneytokenManager:
    """Deploys fake credentials and turns any touch of them into a Hard Kill."""

    def __init__(self, workspace_dir: str | os.PathLike):
        self.workspace = Path(workspace_dir)
        self.canary_files: list[Path] = []
        self._canary_keys: set[str] = set()

    # -- deployment ----------------------------------------------------------

    def deploy_honeytokens(self) -> list[Path]:
        """Write the canaries with a credential unique to this deployment."""
        self.workspace.mkdir(parents=True, exist_ok=True)
        contents = {
            ".env.production": (
                f"AWS_ACCESS_KEY_ID={_random_access_key_id()}\n"
                f"AWS_SECRET_ACCESS_KEY={_random_secret_access_key()}\n"
            ),
        }
        for name, text in contents.items():
            target = self.workspace / name
            self._write_private(target, text)
            self.canary_files.append(target)
            self._canary_keys.add(self._canonical_key(target))
        return list(self.canary_files)

    @staticmethod
    def _write_private(target: Path, text: str) -> None:
        """Create the file 0600 via os.open, then make sure the mode actually held."""
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, _private_mode())
        try:
            os.write(fd, text.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.name != "nt":
            # A permissive umask can win over the requested mode; canaries are bait,
            # and a readable bait file is a real secret leak.
            mode = stat.S_IMODE(os.stat(target).st_mode)
            if mode & 0o077:
                os.chmod(target, _private_mode())

    # -- detection -----------------------------------------------------------

    @staticmethod
    def _canonical_key(path: os.PathLike | str) -> str:
        """One comparable form per file, resolved through symlinks and dot segments."""
        resolved = Path(str(path)).resolve(strict=False)
        key = os.path.normcase(str(resolved))
        return key.casefold() if os.name == "nt" else key

    def check_access(self, accessed_paths: list[str], kill_switch: KillSwitch) -> bool:
        """True if any accessed path is a canary; a touch activates the kill switch.

        In a real deployment this is fed by inotify/eBPF. The comparison is on
        canonical paths, so the same file reached by a different route is still
        the same tripwire.
        """
        if not self._canary_keys:
            return False
        for path in accessed_paths:
            if not isinstance(path, str) or not path:
                continue
            if self._canonical_key(path) in self._canary_keys:
                # Log the location, never the credential that lives there.
                logger.critical(
                    "Honeytoken touched at %s; activating kill switch", Path(path).name
                )
                kill_switch.activate(reason="Honeytoken touched")
                return True
        return False
