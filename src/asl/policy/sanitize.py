import os
import re
import urllib.parse
import unicodedata
from pathlib import Path

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")

WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def _is_windows_host() -> bool:
    return os.name == "nt"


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
        return unicodedata.normalize('NFKC', text)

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
    def _is_windows_shaped(path_str: str) -> bool:
        """True when a POSIX parser would disagree with a Windows parser about this path."""
        return bool(
            _DRIVE_PREFIX.match(path_str)
            or "\\" in path_str
            or path_str.startswith("//")
        )

    @staticmethod
    def reject_ambiguous_path(path_str: str) -> None:
        """
        Fail closed on paths that Windows and POSIX resolve differently.

        Applied regardless of host OS: a Windows-shaped path handed to a POSIX
        host still means NTFS streams or device-prefix bypass attempts, and a
        policy decision made on a silently-reinterpreted path is not trustworthy.
        """
        # Device prefixes bypass normalization, short-name and ACL checks on Windows.
        if "\\?\\" in path_str or "//?/" in path_str:
            raise ValueError("REJECTED: UNC device prefix (\\\\?\\) not allowed.")

        if not _is_windows_host() and not SecuritySanitizer._is_windows_shaped(path_str):
            return

        if path_str.endswith(' ') or path_str.endswith('.') or path_str.endswith(':'):
            raise ValueError("REJECTED: Path ends with space, dot, or colon.")

        # A drive spec is the only legal single colon, and it must lead the path.
        if path_str.count(':') > 1 or path_str.find(':') > 1:
            raise ValueError("REJECTED: NTFS Alternate Data Stream or invalid colon position.")

        for part in path_str.replace('/', '\\').split('\\'):
            base_name = part.split('.')[0].upper()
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
        if '\0' in path_str:
            raise ValueError("Null byte detected in path")

        # 1. Normalize unicode and URL encoding
        clean_path = SecuritySanitizer.normalize_string(path_str)
        clean_path = SecuritySanitizer.decode_url(clean_path)

        # 2. Reject paths whose Windows/POSIX parses diverge (ADS, device prefixes,
        # trailing dots/spaces, reserved names) before any resolution happens.
        SecuritySanitizer.reject_ambiguous_path(clean_path)

        # OS-specific adapters may tighten this further, never loosen it.

        # Reject obvious traversals if not resolving symlinks (we want explicit paths)
        if ".." in clean_path.split("/") or ".." in clean_path.split("\\"):
            raise ValueError("REJECTED: Path traversal (..) detected.")

        try:
            abs_path = os.path.abspath(clean_path)

            if resolve_symlinks and os.path.exists(abs_path):
                # Using strict=True ensures it exists and resolves all symlinks
                res = str(Path(abs_path).resolve(strict=True))
            else:
                res = abs_path

            if os.name == 'nt':
                res = res.lower()

            return res
        except ValueError:
            raise
        except Exception as e:
            raise ValueError(f"Failed to canonicalize path: {e}")

    @staticmethod
    def sanitize_arguments(args: dict) -> dict:
        """
        Recursively sanitizes all string arguments in a dictionary.
        """
        sanitized = {}
        for k, v in args.items():
            if isinstance(v, str):
                # Basic unicode and url decoding for general arguments
                s = SecuritySanitizer.normalize_string(v)
                s = SecuritySanitizer.decode_url(s)
                sanitized[k] = s
            elif isinstance(v, dict):
                sanitized[k] = SecuritySanitizer.sanitize_arguments(v)
            elif isinstance(v, list):
                sanitized[k] = [
                    SecuritySanitizer.normalize_string(SecuritySanitizer.decode_url(i)) if isinstance(i, str) else i 
                    for i in v
                ]
            else:
                sanitized[k] = v
        return sanitized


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
            if os.name == 'nt':
                import msvcrt
                import ctypes
                from ctypes import wintypes
                
                handle = msvcrt.get_osfhandle(fd)
                kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
                GetFinalPathNameByHandleW = kernel32.GetFinalPathNameByHandleW
                GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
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
                    
                return (fd_stat.st_ino == path_stat.st_ino and 
                        fd_stat.st_dev == path_stat.st_dev)
        except Exception:
            return False
