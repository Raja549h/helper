import pytest
import os
import sys

# Add root to sys.path so we can import from contrib
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from contrib.windows_hardening.sanitize_ext import enforce_windows_strict_rejections

def test_windows_ntfs_streams():
    if os.name != 'nt':
        pytest.skip("Windows only")
        
    # Standard stream
    with pytest.raises(ValueError, match="REJECTED"):
        enforce_windows_strict_rejections("C:\\foo\\bar.txt:stream")
        
    # Empty stream (colon at end)
    with pytest.raises(ValueError, match="REJECTED"):
        enforce_windows_strict_rejections("C:\\foo\\bar.txt:")

def test_windows_reserved_names():
    if os.name != 'nt':
        pytest.skip("Windows only")
        
    reserved = ["CON", "PRN", "AUX", "NUL", "COM1", "LPT9"]
    for r in reserved:
        with pytest.raises(ValueError, match="Reserved Windows device name"):
            enforce_windows_strict_rejections(f"C:\\foo\\{r}\\bar.txt")
        with pytest.raises(ValueError, match="Reserved Windows device name"):
            enforce_windows_strict_rejections(f"C:\\foo\\{r}.txt")

def test_windows_trailing_chars():
    if os.name != 'nt':
        pytest.skip("Windows only")
        
    with pytest.raises(ValueError, match="REJECTED"):
        enforce_windows_strict_rejections("C:\\foo\\bar ")
    with pytest.raises(ValueError, match="REJECTED"):
        enforce_windows_strict_rejections("C:\\foo\\bar.")

def test_windows_unc_and_case():
    if os.name != 'nt':
        pytest.skip("Windows only")
        
    # UNC device bypass attempts
    with pytest.raises(ValueError, match="UNC device prefix"):
        enforce_windows_strict_rejections("\\\\?\\C:\\foo")
    with pytest.raises(ValueError, match="UNC device prefix"):
        enforce_windows_strict_rejections("//?/C:/foo")
