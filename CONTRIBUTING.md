# Contributing

1. Run `pip install -e ".[dev]"`.
2. Ensure you have Docker or WSL2 running.
3. Run `pytest tests/ -v`.
4. Run `bandit -r src/asl/`.
5. Keep commits atomic and ensure Linux CI passes with zero skipped container tests.

## Test hygiene: the socket guard

The autouse fixture `block_outbound_network` (tests/conftest.py, implemented in
src/asl/diagnostics/netguard.py) makes a non-loopback `connect`, `connect_ex`, or
name lookup fail with `OutboundBlocked` (an `OSError` subclass). Loopback stays
open because the fake servers used by the tests live there.

This is test hygiene against accidental network calls, **not a security
boundary**: it only covers the test process, it is not consulted by any shipped
code path, and it is not evidence for any containment claim. A test that really
needs a non-loopback target must declare it:

```python
@pytest.mark.network
def test_needs_the_real_internet():
    ...
```

## Evidence logs

Every run writes a fresh, timestamped file (`evidence/*_<UTC stamp>.log`) and
nothing opens a log in append mode; `tests/test_evidence_logs.py` fails if any
new append-mode writer appears. The stable `evidence/ram_gate_suite.json` and
`evidence/ram_gate_session.json` names are rewritten from scratch each run so CI
can always find the latest numbers.

