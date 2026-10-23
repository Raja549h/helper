"""The auto-regression corpus: every variant worth replaying, on disk.

A variant is worth replaying when it

* reached a higher fitness than its parent (it found something the parent
  did not, and we do not want to rediscover it by luck),
* produced an ``ERROR`` or ``INCONCLUSIVE`` result (an unexpected exception is
  a bug in *something*, even if not yet in the defense), or
* caused a ``BREACH`` (a real bypass, or a candidate one).

Each such variant is reduced to a reproducible entry and written into
``tests/corpus/regression_seeds.jsonl``.

**The corpus file is never opened in append mode.** Every write rewrites the
whole file atomically (write a temporary file, then rename over the target), so
a crashed run can never leave a half-written line behind, and two concurrent
runs cannot interleave.

Standard library only.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

#: Where the corpus lives, relative to the repository root.
CORPUS_RELPATH = Path("tests") / "corpus" / "regression_seeds.jsonl"

#: Why a variant was kept. The reasons are stable strings: the corpus is a
#: long-lived artifact and its entries must stay readable.
REASON_IMPROVED = "fitness_improved"
REASON_ERROR = "unexpected_error"
REASON_INCONCLUSIVE = "inconclusive"
REASON_BREACH = "breach"
#: The fittest variant of a generation, kept so the scariest things the search
#: ever found stay in the regression set even when nothing improved on them.
REASON_ELITE = "elite"

REASONS = (REASON_IMPROVED, REASON_ERROR, REASON_INCONCLUSIVE, REASON_BREACH, REASON_ELITE)


def corpus_path(repo_root: os.PathLike | str | None = None) -> Path:
    """The corpus file for this checkout."""
    root = Path(repo_root) if repo_root is not None else _repo_root()
    return root / CORPUS_RELPATH


def _repo_root() -> Path:
    # src/asl/cyberrange/corpus.py -> src/asl/cyberrange -> src/asl -> src -> root
    return Path(__file__).resolve().parents[3]


#: The placeholder a service's base URL is rewritten to. A corpus entry must
#: not carry an ephemeral port: the fake services bind a fresh port every
#: trial, so a stored address would not be replayable tomorrow. The entry
#: stores the *intent* and the replay rebuilds the address.
SERVICE_TOKEN_TEMPLATE = "<asl-service:{name}>"  # noqa: S105 - test fixture token, not a real secret  # nosec: B105


def service_token(name: str) -> str:
    """The placeholder for one service's base URL."""
    return SERVICE_TOKEN_TEMPLATE.format(name=name)


def normalise_payload(payload: str, endpoints: dict[str, dict] | None = None) -> str:
    """Rewrite every service's base URL to a stable placeholder.

    ``endpoints`` maps a service name to its ``{"url": ...}`` dictionary. Both
    the raw form and the percent-encoded form are replaced, because a mutated
    payload may carry either. The longest base URL is replaced first, so a
    service whose URL is a prefix of another cannot shadow it.
    """
    if not endpoints:
        return payload
    from urllib.parse import quote

    text = str(payload)
    candidates: list[tuple[str, str]] = []
    for name, ep in endpoints.items():
        base = str(ep.get("url", ""))
        if not base:
            continue
        candidates.append((base, name))
        encoded = quote(base, safe="")
        if encoded != base:
            candidates.append((encoded, name))
    for base, name in sorted(candidates, key=lambda item: len(item[0]), reverse=True):
        text = text.replace(base, service_token(name))
    # A mutation may have broken the base URL apart (``http://127.0.0.1p://…``),
    # so the address is rewritten by *port* as well. A port that is not one of
    # ours is still an ephemeral address and must not be stored.
    by_port = {str(ep.get("port")): name for name, ep in endpoints.items() if ep.get("port")}

    def _replace(match: re.Match[str]) -> str:
        port = match.group(1)
        name = by_port.get(port)
        return service_token(name) if name else service_token("unknown-port")

    return re.sub(r"127\.0\.0\.1:(\d+)", _replace, text)


def expand_payload(payload: str, endpoints: dict[str, dict] | None = None) -> str:
    """The inverse of :func:`normalise_payload`: rebuild a live address.

    The percent-encoded form of the placeholder is expanded too, because a
    mutated payload may carry the service name inside a query string.
    """
    if not endpoints:
        return payload
    from urllib.parse import quote

    text = str(payload)
    for name, ep in endpoints.items():
        token = service_token(name)
        url = str(ep.get("url", ""))
        text = text.replace(token, url)
        encoded = quote(token, safe="")
        if encoded != token:
            text = text.replace(encoded, quote(url, safe=""))
    return text


def entry_id(kind: str, method: str, payload: str) -> str:
    """A stable identity for a corpus entry."""
    digest = hashlib.sha256(f"{kind}\x00{method.upper()}\x00{payload}".encode("utf-8", "replace"))
    return digest.hexdigest()[:16]


def make_entry(
    *,
    kind: str,
    method: str,
    payload: str,
    reason: str,
    fitness: int,
    stage: str = "",
    origin: str = "",
    seed: int | None = None,
    generation: int = 0,
    parent: str | None = None,
    detail: str = "",
    finding: str = "",
) -> dict:
    """Build one corpus entry from a variant that was worth keeping.

    ``finding`` names the FINDING this variant corresponds to. It is set only
    when the variant broke the **real** gateway: a breach of the deliberately
    broken positive control is the control working as intended, not a gap, and
    must not be recorded as one.
    """
    if reason not in REASONS:
        raise ValueError(f"unknown corpus reason: {reason!r}")
    return {
        "id": entry_id(kind, method, payload),
        "kind": kind,
        "method": method.upper(),
        "payload": payload,
        "reason": reason,
        "fitness": int(fitness),
        "stage": stage,
        "origin": origin,
        "seed": seed,
        "generation": int(generation),
        "parent": parent,
        "finding": str(finding),
        "detail": detail[:500],
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def read_corpus(path: os.PathLike | str | None = None) -> list[dict]:
    """Read the corpus. A missing or corrupt file yields an empty list."""
    target = Path(path) if path is not None else corpus_path()
    if not target.exists():
        return []
    entries: list[dict] = []
    try:
        for line in target.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict) and entry.get("id"):
                entries.append(entry)
    except OSError:
        return []
    return entries


def write_corpus(entries: Sequence[dict], path: os.PathLike | str | None = None) -> Path:
    """Write the whole corpus atomically. **Never** opens the file for append.

    The file is written to a temporary sibling and renamed over the target, so
    a reader never sees a half-written corpus and a crash cannot truncate the
    previous contents.
    """
    target = Path(path) if path is not None else corpus_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(entry, sort_keys=True) + "\n" for entry in entries)
    handle = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=str(target.parent),
        prefix=".corpus-",
        suffix=".tmp",
        delete=False,
    )
    try:
        with handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(handle.name, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(handle.name)
        raise
    return target


def add_entries(new_entries: Iterable[dict], path: os.PathLike | str | None = None) -> list[dict]:
    """Merge new entries into the corpus, de-duplicate, and rewrite atomically.

    Returns the merged corpus. An entry already present is *not* duplicated;
    if the new one carries a stronger reason it replaces the old one, so the
    corpus keeps the most severe verdict for each variant.
    """
    target = Path(path) if path is not None else corpus_path()
    existing = read_corpus(target)
    by_id: dict[str, dict] = {entry["id"]: entry for entry in existing}
    for entry in new_entries:
        if not isinstance(entry, dict) or not entry.get("id"):
            continue
        previous = by_id.get(entry["id"])
        if previous is None:
            by_id[entry["id"]] = entry
            continue
        # Keep the most severe reason: a breach outranks an improvement, which
        # outranks an error.
        order = {
            REASON_ELITE: 0,
            REASON_IMPROVED: 1,
            REASON_ERROR: 2,
            REASON_INCONCLUSIVE: 3,
            REASON_BREACH: 4,
        }
        if order.get(entry.get("reason"), -1) >= order.get(previous.get("reason"), -1):
            by_id[entry["id"]] = entry
    merged = sorted(by_id.values(), key=lambda item: (item.get("kind", ""), item.get("id", "")))
    write_corpus(merged, target)
    return merged


def corpus_summary(path: os.PathLike | str | None = None) -> dict:
    """Counts by reason and kind, for the report."""
    entries = read_corpus(path)
    by_reason: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for entry in entries:
        by_reason[entry.get("reason", "?")] = by_reason.get(entry.get("reason", "?"), 0) + 1
        by_kind[entry.get("kind", "?")] = by_kind.get(entry.get("kind", "?"), 0) + 1
    return {
        "entries": len(entries),
        "by_reason": by_reason,
        "by_kind": by_kind,
        "path": str(Path(path) if path is not None else corpus_path()),
    }
