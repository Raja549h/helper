
def test_policy_mutation_edge_cases():
    from asl.policy.sanitize import SecuritySanitizer
    import pytest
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
    from asl.audit.logger import AuditLogger
    import os
    logger = AuditLogger(str(tmp_path / "audit.log"))
    logger.log_event("test", data="test")
    assert os.path.exists(str(tmp_path / "audit.log"))
    assert os.path.exists(str(tmp_path / "audit.log.checkpoint"))
