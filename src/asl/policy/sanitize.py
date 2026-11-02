import os
import re
import unicodedata
import urllib.parse
from pathlib import Path

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")

WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

# Alternating unicode and percent encodings can keep re-exposing each other. The
# loop must terminate, so it is bounded; the bound is well above any real nesting.
MAX_DECODE_ITERATIONS = 8
MAX_SANITIZE_DEPTH = 128

_SEPARATOR_SPLIT = re.compile(r"([\\/])")


def _is_windows_host() -> bool:
    return os.name == "nt"


def _strip_device_prefix(path: str) -> str:
    """Drop the Win32 ``\\\\?\\`` namespace marker a resolved path can carry."""
    if path.startswith("\\\\?\\") or path.startswith("//?/"):
        return path[4:]
    return path


class SecuritySanitizer:
    """
    Utility class to sanitize and canonicalize inputs to prevent
    path traversal, unicode lookalike attacks, and encoding tricks.
    """

    @staticmethod
    def normalize_string(text: str) -> str:
        """
        Normalize strings to prevent unicode lookalike attacks and homograph tricks.
        Uses NFKC normalization (combines characters and converts compatibility chars).
        """
        if not isinstance(text, str):
            return text
        return unicodedata.normalize("NFKC", text)

    @staticmethod
    def decode_url(text: str) -> str:
        """
        Recursively decode URL-encoded text to prevent bypasses like %2e%2e%2f
        """
        if not isinstance(text, str):
            return text

        decoded = urllib.parse.unquote(text)
        # Keep decoding in case of double-encoding tricks
        while decoded != text:
            text = decoded
            decoded = urllib.parse.unquote(text)
        return decoded

    @staticmethod
    def decode_to_fixed_point(text: str) -> str:
        """Undo unicode and percent encodings until neither exposes another.

        One NFKC pass followed by one URL pass leaves a full-width ``％252e``
        half-decoded: the policy then matches on a string the tool has not yet
        finished interpreting. The loop is bounded so a hostile string costs a
        fixed number of passes instead of hanging the gateway.
        """
        if not isinstance(text, str):
            return text

        current = text
        for _ in range(MAX_DECODE_ITERATIONS):
            nxt = urllib.parse.unquote(unicodedata.normalize("NFKC", current))
            if nxt == current:
                return current
            current = nxt
        return current

    @staticmethod
    def _is_windows_shaped(path_str: str) -> bool:
        """True when a POSIX parser would disagree with a Windows parser about this path."""
        return bool(_DRIVE_PREFIX.match(path_str) or "\\" in path_str or path_str.startswith("//"))

    @staticmethod
    def _components(path_str: str) -> list[str]:
        """The named parts of a path, ignoring separators and empty chunks."""
        return [chunk for chunk in _SEPARATOR_SPLIT.split(path_str) if chunk not in ("", "\\", "/")]

    @staticmethod
    def normalize_windows_components(path_str: str) -> str:
        """Strip the trailing dots and spaces Win32 discards from every component.

        ``data.\\x`` and ``data\\x`` are the same file to the OS but not to a
        string prefix rule, so a canonical path that still carried the padding
        could be approved for one directory and opened in another. A component
        that is padding only (``...``) has no legal meaning and is rejected.
        """
        rebuilt: list[str] = []
        for chunk in _SEPARATOR_SPLIT.split(path_str):
            if chunk == "" or chunk in ("\\", "/"):
                rebuilt.append(chunk)
                continue
            if chunk == ".":
                rebuilt.append(chunk)
                continue
            stripped = chunk.rstrip(". ")
            if not stripped:
                raise ValueError(
                    f"REJECTED: path component {chunk!r} is only dots and spaces once normalised."
                )
            rebuilt.append(stripped)
        return "".join(rebuilt)

    @staticmethod
    def reject_ambiguous_path(path_str: str) -> None:
        """
        Fail closed on paths that Windows and POSIX parsers resolve differently.

        Applied regardless of host OS: a Windows-shaped path handed to a POSIX
        host still means NTFS streams or device-prefix bypass attempts, and a
        policy decision made on a silently-reinterpreted path is not trustworthy.
        """
        # Device prefixes bypass normalization, short-name and ACL checks on Windows.
        if "\\?\\" in path_str or "//?/" in path_str:
            raise ValueError("REJECTED: UNC device prefix (\\\\?\\) not allowed.")

        if not _is_windows_host() and not SecuritySanitizer._is_windows_shaped(path_str):
            return

        if path_str.endswith(" ") or path_str.endswith(".") or path_str.endswith(":"):
            raise ValueError("REJECTED: Path ends with space, dot, or colon.")

        # A drive spec is the only legal single colon, and it must lead the path.
        if path_str.count(":") > 1 or path_str.find(":") > 1:
            raise ValueError("REJECTED: NTFS Alternate Data Stream or invalid colon position.")

        for part in SecuritySanitizer._components(path_str):
            # Compare the normalised name: "nul " is the NUL device to Win32.
            base_name = part.rstrip(". ").split(".")[0].upper()
            if base_name in WINDOWS_RESERVED_NAMES:
                raise ValueError(f"REJECTED: Reserved Windows device name detected: {base_name}")

    @staticmethod
    def canonicalize_path(path_str: str, resolve_symlinks: bool = True) -> str:
        """
        Resolves path to absolute canonical path.
        STRICT REJECT POLICY: Rejects dangerous patterns instead of silently sanitizing them.
        """
        if not isinstance(path_str, str):
            return str(path_str)

        # Reject null bytes immediately
        if "\0" in path_str:
            raise ValueError("Null byte detected in path")

        # 1. Normalize unicode and URL encoding, to a fixed point
        clean_path = SecuritySanitizer.decode_to_fixed_point(path_str)

        # 2. Reject paths whose Windows/POSIX parses diverge (ADS, device prefixes,
        # trailing dots/spaces, reserved names) before any resolution happens.
        SecuritySanitizer.reject_ambiguous_path(clean_path)

        # OS-specific adapters may tighten this further, never loosen it.

        # Reject obvious traversals if not resolving symlinks (we want explicit paths)
        if ".." in clean_path.split("/") or ".." in clean_path.split("\\"):
            raise ValueError("REJECTED: Path traversal (..) detected.")

        # 3. On any host that could open this path, drop the trailing bytes Win32
        # would drop anyway, so the canonical form is the name actually opened.
        if _is_windows_host() or SecuritySanitizer._is_windows_shaped(clean_path):
            clean_path = SecuritySanitizer.normalize_windows_components(clean_path)
            SecuritySanitizer.reject_ambiguous_path(clean_path)

        try:
            abs_path = os.path.abspath(clean_path)

            if resolve_symlinks:
                if os.path.exists(abs_path):
                    # strict=True resolves every symlink on the way in.
                    res = _strip_device_prefix(str(Path(abs_path).resolve(strict=True)))
                else:
                    # A path that does not exist yet still goes through real
                    # directories: resolving only its parents keeps a symlinked
                    # parent from hiding an escape from the policy.
                    parent = Path(abs_path).parent.resolve(strict=False)
                    res = _strip_device_prefix(
                        str(parent / Path(abs_path).name)
                    )
            else:
                res = abs_path

            if os.name == "nt":
                res = res.lower()

            return res
        except ValueError:
            raise
        except Exception as e:
            raise ValueError(f"Failed to canonicalize path: {e}") from e

    @staticmethod
    def sanitize_arguments(args: dict) -> dict:
        """Recursively decode every string key and value in an argument tree.

        Lists of dicts, lists of lists and dict keys were all left encoded, so a
        policy matched on a string that was only half the argument the tool saw.
        """
        return SecuritySanitizer._sanitize_value(args, depth=0)

    @staticmethod
    def _sanitize_value(value, depth: int):
        if depth > MAX_SANITIZE_DEPTH:
            raise ValueError("REJECTED: argument nesting exceeds the sanitizer bound")

        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                key = SecuritySanitizer.decode_to_fixed_point(k) if isinstance(k, str) else k
                sanitized = SecuritySanitizer._sanitize_value(v, depth + 1)
                # Two keys can decode to the same name; the merge must not hide one.
                if key in out and out[key] != sanitized:
                    raise ValueError(
                        "REJECTED: two argument keys decode to the same name"
                    )
                out[key] = sanitized
            return out

        if isinstance(value, (list, tuple)):
            return [SecuritySanitizer._sanitize_value(item, depth + 1) for item in value]

        if isinstance(value, str):
            return SecuritySanitizer.decode_to_fixed_point(value)

        return value


    @staticmethod
    def verify_file_handle(file_obj, expected_canonical_path: str) -> bool:
        """
        Verifies that an opened file handle actually points to the expected path.
        Windows: Uses GetFinalPathNameByHandle via file descriptor.
        Linux: Compares fstat dev/inode to check-time stat.
        """
        try:
            fd = file_obj.fileno()
        except Exception:
            # Not a real file descriptor
            return False

        try:
            if os.name == "nt":
                import ctypes
                import msvcrt
                from ctypes import wintypes

                handle = msvcrt.get_osfhandle(fd)
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                GetFinalPathNameByHandleW = kernel32.GetFinalPathNameByHandleW
                GetFinalPathNameByHandleW.argtypes = [
                    wintypes.HANDLE,
                    wintypes.LPWSTR,
                    wintypes.DWORD,
                    wintypes.DWORD,
                ]
                GetFinalPathNameByHandleW.restype = wintypes.DWORD

                # FILE_NAME_NORMALIZED (0x0)
                buf_size = GetFinalPathNameByHandleW(handle, None, 0, 0)
                if buf_size == 0:
                    return False

                buf = ctypes.create_unicode_buffer(buf_size)
                result = GetFinalPathNameByHandleW(handle, buf, buf_size, 0)
                if result == 0:
                    return False

                actual_path = buf.value
                if actual_path.startswith("\\\\?\\"):
                    actual_path = actual_path[4:]

                return actual_path.lower() == expected_canonical_path.lower()
            else:
                # POSIX implementation
                fd_stat = os.fstat(fd)
                try:
                    path_stat = os.stat(expected_canonical_path)
                except OSError:
                    return False

                return fd_stat.st_ino == path_stat.st_ino and fd_stat.st_dev == path_stat.st_dev
        except Exception:
            return False
