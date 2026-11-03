"""Owner-only files and cross-process locks, outside the trusted core.

Two things the enforcement path keeps needing, in one place:

* **Private files.** ``0700`` directories and ``0600`` files, created with
  ``os.open(O_WRONLY|O_CREAT|O_EXCL)``, published by atomic temp + fsync +
  ``os.replace``. POSIX mode bits are enforced and a failure raises; Windows has
  no mode bits, so the documented best effort is an ``icacls`` grant and a
  warning when it cannot be applied. Suppressing a permission error is not an
  option -- a secret file that quietly kept its inherited ACL is the bug this
  module exists to prevent.
* **Cross-process locks.** A ``threading.Lock`` serialises one gateway process.
  Two processes appending to the same audit log, or generating the same HMAC key
  on first start, need an OS-level advisory lock, which is what ``file_lock``
  gives (``fcntl.flock`` on POSIX, ``msvcrt.locking`` on Windows).

Standard library only.
"""

from __future__ import annotations

import contextlib
import getpass
import logging
import os
import secrets
import stat
import subprocess  # nosec: B404 - icacls with a fully constructed argument list
import threading
import time
from pathlib import Path

logger = logging.getLogger(__name__)

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600

#: Bounded tolerance for a transient PermissionError on a rename (Windows
#: scanners/indexers hold a deny-write share for tens of milliseconds).
REPLACE_ATTEMPTS = 3
REPLACE_BACKOFF_SECONDS = 0.05

LOCK_TIMEOUT_SECONDS = 10.0
LOCK_POLL_SECONDS = 0.01
ICACLS_TIMEOUT_SECONDS = 10.0

#: Lock paths this thread already holds, so a nested ``file_lock`` is a no-op
#: instead of a self-deadlock.
_HELD = threading.local()


def _held_keys() -> set[str]:
    keys = getattr(_HELD, "keys", None)
    if keys is None:
        keys = set()
        _HELD.keys = keys
    return keys


def replace_with_retry(src: str | os.PathLike, dst: str | os.PathLike) -> None:
    """``os.replace`` with a bounded retry on PermissionError.

    A persistent denial still raises: three attempts is the whole tolerance, not
    a way to eventually ignore a real failure.
    """
    for attempt in range(1, REPLACE_ATTEMPTS + 1):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt >= REPLACE_ATTEMPTS:
                raise
            time.sleep(REPLACE_BACKOFF_SECONDS * attempt)


def _acquire(fd: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    if os.name == "nt":
        import msvcrt

        while True:
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(LOCK_POLL_SECONDS)

    import fcntl

    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(LOCK_POLL_SECONDS)


def _release(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        with contextlib.suppress(OSError):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        return
    import fcntl

    with contextlib.suppress(OSError):
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def file_lock(path: str | os.PathLike, *, timeout: float = LOCK_TIMEOUT_SECONDS):
    """Hold an exclusive, cross-process lock tied to ``path``.

    The lock lives in a sidecar so the protected file keeps its own contents and
    mode. It is never deleted: an unlink-and-recreate cycle lets a second process
    lock a *new* inode and both believe they own the file.

    Re-entrant for the current thread. Callers that lock a file and then call
    something that locks it again would otherwise deadlock against themselves --
    and an OS advisory lock taken through a second file descriptor is refused,
    not queued, so the retry loop would spin until the timeout.
    """
    lock_path = Path(str(path) + ".lock")
    key = str(lock_path.resolve())
    held = _held_keys()
    if key in held:
        yield lock_path
        return

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, PRIVATE_FILE_MODE)
    try:
        _acquire(fd, timeout)
        held.add(key)
        try:
            yield lock_path
        finally:
            held.discard(key)
            _release(fd)
    finally:
        os.close(fd)


def _windows_acl(path: Path, *, directory: bool) -> None:
    """Best-effort owner-only ACL. Windows has no mode bits, only inheritable ACEs.

    Documented as best effort on purpose: ``icacls`` can fail (no permission on
    the volume, a roaming profile, a read-only share) and on Windows that is a
    warning to the operator, not a reason to abort a write that already happened
    with the file created 0600-equivalent for the current user.
    """
    user = os.environ.get("USERNAME") or getpass.getuser()
    rights = ":F" if directory else ":F"
    command = ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}{rights}"]
    if directory:
        command[-1] = f"{user}:(OI)(CI)F"
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell  # nosec: B603
            command,
            capture_output=True,
            timeout=ICACLS_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        logger.warning("Could not apply an owner-only ACL to %s", path.name)
        return
    if completed.returncode != 0:
        logger.warning("Could not apply an owner-only ACL to %s", path.name)


def enforce_private(path: Path, *, directory: bool) -> Path:
    """Make ``path`` owner-only and prove it. Raises when POSIX hardening fails."""
    if os.name == "nt":
        _windows_acl(path, directory=directory)
        return path

    wanted = PRIVATE_DIR_MODE if directory else PRIVATE_FILE_MODE
    os.chmod(str(path), wanted)
    actual = stat.S_IMODE(os.stat(path).st_mode)
    if actual & 0o077:
        raise OSError(f"{path.name} is group/world accessible ({oct(actual)})")
    return path


def ensure_private_dir(path: str | os.PathLike) -> Path:
    """Create (or harden) a ``0700`` directory. Never a ``0755`` one by accident."""
    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True)
    return enforce_private(directory, directory=True)


def _unique_tmp_name(target: Path) -> Path:
    return target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"


def write_private_file(path: str | os.PathLike, blob: bytes) -> Path:
    """Write ``blob`` to a private file: O_EXCL create, fsync, atomic replace.

    The temp file is created exclusively (so a pre-planted symlink or a racing
    writer cannot redirect or win the write), fsynced before it is published, and
    moved into place with a bounded retry. A failure cleans up the temp file and
    still raises: the caller's write is not complete.
    """
    target = Path(path)
    ensure_private_dir(target.parent)

    tmp_path: Path | None = None
    for _ in range(8):
        candidate = _unique_tmp_name(target)
        try:
            fd = os.open(str(candidate), os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
        except FileExistsError:
            continue
        tmp_path = candidate
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(blob)
                handle.flush()
                os.fsync(handle.fileno())
            enforce_private(tmp_path, directory=False)
            replace_with_retry(tmp_path, target)
        except BaseException:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
            raise
        enforce_private(target, directory=False)
        return target

    raise OSError("could not create a private temporary file")
