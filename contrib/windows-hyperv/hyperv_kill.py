"""Contrib shim: the Hyper-V supervisor lives in the ASL core.

Kept so existing deployments that reference contrib/windows-hyperv/hyperv_kill.py
keep working. Edit the lease logic in src/asl/safety/hyperv_kill.py instead.
"""

from asl.safety.hyperv_kill import (  # noqa: F401
    HyperVSupervisor,
    enforce_all,
    main,
)
from asl.safety.hyperv_kill import (
    stop_vm_powershell as hard_kill_hyperv,
)

__all__ = ["HyperVSupervisor", "hard_kill_hyperv", "enforce_all", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
