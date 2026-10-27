"""Optional adapters that plug ASL's seams into external systems.

These are deliberately *not* part of the trusted core: an adapter that talks to
the outside world must never carry authority. Each one is interface-only until
backed by a passing test (see ``docs/invariants.md`` for the honest statuses).
"""
