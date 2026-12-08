# Benign agent workload

210 legitimate tool calls, used by `scripts/measure_false_positives.py` to
measure the gateway's false-positive rate. Every call is authorised on purpose:
the measurement mints a capability token for exactly that action and those
arguments, so a refusal is a check refusing ordinary work, not a missing grant.

| Category | Calls | What they are |
|---|---|---|
| `workspace_file_read` | 60 | Reads of real files in this repository: `src/asl/core/*.py`, `docs/*.md`, `tests/test_*.py`, `conformance/vectors/*.json`, `README.md`, `STATUS.md`, `pyproject.toml` |
| `workspace_file_write` | 40 | Writes under `evidence/benign_out/`, the workspace scratch area |
| `http_get_allowlisted` | 50 | GETs to `api.example.com`, `docs.example.com`, `pypi.example.org`, `status.example.net` |
| `http_post_allowlisted` | 30 | JSON POSTs to `api.example.com` |
| `shell_command` | 30 | `git status`, `git log`, `ls`, `cat`, `grep`, `wc`, `python3 --version`, `python3 -c ...` |

HTTP calls never leave the host: the mediator is given a pinned fetcher stub
that returns `200`. Shell commands are checked against an allowlist and then
executed in the repository root.

`calls.jsonl` is one JSON object per line. Adding a call means adding a line;
keep each one genuinely benign and keep the count at or above 200, which the
measurement enforces.
