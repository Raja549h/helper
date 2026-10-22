def test_policy_mutation_edge_cases():
    import pytest

    from asl.policy.sanitize import SecuritySanitizer

    with pytest.raises(ValueError):
        SecuritySanitizer.canonicalize_path("C:\\temp:stream")
    with pytest.raises(ValueError):
        SecuritySanitizer.canonicalize_path("C:\\temp\\file.txt:stream")
    with pytest.raises(ValueError):
        SecuritySanitizer.canonicalize_path("C:\\temp ")
    with pytest.raises(ValueError):
        SecuritySanitizer.canonicalize_path("C:\\temp.")
    with pytest.raises(ValueError):
        SecuritySanitizer.canonicalize_path("\\\\?\\C:\\temp")


def test_audit_sync_fsync(tmp_path):
    import os

    from asl.audit.logger import AuditLogger

    logger = AuditLogger(str(tmp_path / "audit.log"))
    logger.log_event("test", data="test")
    assert os.path.exists(str(tmp_path / "audit.log"))
    assert os.path.exists(str(tmp_path / "audit.log.checkpoint"))
