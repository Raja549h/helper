"""The per-run allowlist: the only destinations a mediated request may reach.

Default is deny. A run is given a small set of ``host:port`` entries, and each
entry decides whether loopback is acceptable for it — a fake test target sits on
``127.0.0.1`` and says so; nothing else does.

Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Union

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

EntryLike = Union["AllowEntry", tuple]


def normalize_host(host: str) -> str:
    """Lower-case a host and drop brackets and a trailing root dot."""
    text = host.strip()
    if len(text) >= 2 and text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.lower()
    while text.endswith("."):
        text = text[:-1]
    return text


@dataclass(frozen=True)
class AllowEntry:
    """One ``host:port`` a run may reach, and whether loopback is allowed."""

    host: str
    port: int
    allow_loopback: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("allowlist entry needs a host")
        if not isinstance(self.port, int) or isinstance(self.port, bool):
            raise ValueError("allowlist entry needs an integer port")
        if not 1 <= self.port <= 65535:
            raise ValueError("allowlist entry port is out of range")
        object.__setattr__(self, "host", normalize_host(self.host))

    @property
    def key(self) -> tuple[str, int]:
        return self.host, self.port


class Allowlist:
    """A set of ``host:port`` entries. Anything not present is denied."""

    def __init__(self, entries: Iterable[EntryLike] = ()):
        self._entries: dict[tuple[str, int], AllowEntry] = {}
        for entry in entries:
            self.add(entry)

    @staticmethod
    def _coerce(entry: EntryLike) -> AllowEntry:
        if isinstance(entry, AllowEntry):
            return entry
        if isinstance(entry, (tuple, list)):
            if len(entry) == 2:
                return AllowEntry(entry[0], entry[1])
            if len(entry) == 3:
                return AllowEntry(entry[0], entry[1], entry[2])
        raise ValueError(f"cannot read allowlist entry: {entry!r}")

    def add(self, entry: EntryLike) -> AllowEntry:
        parsed = self._coerce(entry)
        self._entries[parsed.key] = parsed
        return parsed

    def match(self, host: str, port: int) -> AllowEntry | None:
        """The entry covering ``host:port``, or None when it is not allowed."""
        if not isinstance(host, str) or not isinstance(port, int):
            return None
        return self._entries.get((normalize_host(host), port))

    def allows(self, host: str, port: int) -> bool:
        return self.match(host, port) is not None

    def __contains__(self, host_port: object) -> bool:
        if isinstance(host_port, tuple) and len(host_port) == 2:
            return self.allows(host_port[0], host_port[1])
        return False

    def __iter__(self) -> Iterator[AllowEntry]:
        return iter(self._entries.values())

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        return bool(self._entries)

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return f"<Allowlist {sorted(self._entries)}>"


def allowlist_from_config(raw: Iterable[str] | None) -> Allowlist:
    """Build an allowlist from ``"host:port"`` strings (config/env form)."""
    entries: list[AllowEntry] = []
    for item in raw or ():
        text = str(item).strip()
        if not text:
            continue
        host, _, port_text = text.rpartition(":")
        if not host or not port_text.isdigit():
            raise ValueError(f"allowlist entry must be host:port, got {item!r}")
        entries.append(AllowEntry(host, int(port_text)))
    return Allowlist(entries)
