import os
import pytest
from asl.policy.sanitize import SecuritySanitizer

def test_normalize_string():
    # NFKC normalizes compatibility characters like ﬀ to ff
    assert SecuritySanitizer.normalize_string("ﬀ") == "ff"
    
def test_decode_url():
    assert SecuritySanitizer.decode_url("test%20url") == "test url"
    # Double encoding
    assert SecuritySanitizer.decode_url("%252e%252e%252f") == "../"

def test_canonicalize_path_traversal():
    attack = "/safe/dir/../../etc/passwd"
    with pytest.raises(ValueError, match="REJECTED: Path traversal"):
        SecuritySanitizer.canonicalize_path(attack, resolve_symlinks=False)

def test_canonicalize_path_null_byte():
    with pytest.raises(ValueError, match="Null byte"):
        SecuritySanitizer.canonicalize_path("/safe/dir\0/file.txt")

def test_sanitize_arguments():
    args = {
        "path": "/safe/dir/%2e%2e%2f",
        "nested": {
            "url": "https://example.com/a%20b"
        },
        "list": ["%252e", "normal"]
    }
    sanitized = SecuritySanitizer.sanitize_arguments(args)
    assert sanitized["path"] == "/safe/dir/../"
    assert sanitized["nested"]["url"] == "https://example.com/a b"
    assert sanitized["list"][0] == "."

def test_verify_file_handle_swap(tmp_path):
    import os
    from asl.policy.sanitize import SecuritySanitizer

    # Create two files
    file1 = tmp_path / "safe.txt"
    file1.touch()

    file2 = tmp_path / "secret.txt"
    file2.touch()

    can_safe = SecuritySanitizer.canonicalize_path(str(file1))

    # Open the safe file
    with open(file1, "r") as f:
        # Before any swap, verification should succeed
        assert SecuritySanitizer.verify_file_handle(f, can_safe) is True

        # In a real TOCTOU attack, the attacker swaps the file here.
        # We simulate the OS path resolving to something else or passing the wrong canonical path.
        can_secret = SecuritySanitizer.canonicalize_path(str(file2))
        assert SecuritySanitizer.verify_file_handle(f, can_secret) is False


class TestAmbiguousPathRejection:
    """Windows/POSIX parser differentials must fail closed on every host."""

    def test_windows_shaped_ads_rejected_on_posix_host(self, monkeypatch):
        monkeypatch.setattr("asl.policy.sanitize._is_windows_host", lambda: False)
        with pytest.raises(ValueError, match="Alternate Data Stream"):
            SecuritySanitizer.canonicalize_path("C:\\temp\\file.txt:stream")

    def test_device_prefix_rejected_on_posix_host(self, monkeypatch):
        monkeypatch.setattr("asl.policy.sanitize._is_windows_host", lambda: False)
        with pytest.raises(ValueError, match="UNC device prefix"):
            SecuritySanitizer.canonicalize_path("//?/etc/passwd")

    def test_reserved_name_rejected_on_posix_host(self, monkeypatch):
        monkeypatch.setattr("asl.policy.sanitize._is_windows_host", lambda: False)
        with pytest.raises(ValueError, match="Reserved Windows device name"):
            SecuritySanitizer.canonicalize_path("\\\\mnt\\share\\CON")
        with pytest.raises(ValueError, match="Reserved Windows device name"):
            SecuritySanitizer.canonicalize_path("C:\\foo\\nul.txt")

    def test_posix_native_reserved_name_is_not_rejected(self, monkeypatch):
        # "CON" is an ordinary filename on POSIX; rejecting it would be
        # over-blocking without removing any Windows risk.
        monkeypatch.setattr("asl.policy.sanitize._is_windows_host", lambda: False)
        result = SecuritySanitizer.canonicalize_path("/srv/share/CON")
        assert result.lower().endswith("con")

    def test_posix_colon_path_allowed_on_posix_host(self, monkeypatch):
        monkeypatch.setattr("asl.policy.sanitize._is_windows_host", lambda: False)
        result = SecuritySanitizer.canonicalize_path("/srv/build/artifact.tar.gz")
        assert result.endswith("artifact.tar.gz")

    def test_unicode_lookalike_drive_is_rejected(self):
        with pytest.raises(ValueError, match="Alternate Data Stream"):
            SecuritySanitizer.canonicalize_path("Ｃ:\\temp\\file.txt:stream")

    def test_url_encoded_ads_is_rejected(self):
        with pytest.raises(ValueError, match="Alternate Data Stream"):
            SecuritySanitizer.canonicalize_path("C%3A%5Ctemp%5Cfile.txt%3Astream")

    def test_double_encoded_device_prefix_is_rejected(self):
        with pytest.raises(ValueError, match="UNC device prefix"):
            SecuritySanitizer.canonicalize_path("%255C%255C%253F%255CC%253A%255Ctemp")

    def test_trailing_space_and_dot_rejected(self):
        for attack in ("C:\\temp ", "C:\\temp.", "C:\\temp:"):
            with pytest.raises(ValueError):
                SecuritySanitizer.canonicalize_path(attack)

    def test_ambiguous_rejection_survives_canonicalize_error_path(self):
        # The rejection is a ValueError, never rewrapped into a generic message.
        with pytest.raises(ValueError, match="UNC device prefix"):
            SecuritySanitizer.canonicalize_path("\\\\?\\C:\\Windows")

    def test_clean_windows_path_still_canonicalizes(self):
        result = SecuritySanitizer.canonicalize_path("C:\\Windows\\notepad.exe")
        assert "notepad.exe" in result.lower()

