"""Grammar generators and mutation operators for the ASL cyber range.

Everything here is **deterministic and seeded**: the same seed produces the same
population, byte for byte. There is no model, no network and no randomness that
is not derived from the seed, so an evolutionary run is reproducible and a
regression seed is a complete description of what was tried.

Four grammar families cover the fifteen threat classes:

``url``
    Scheme casing, userinfo, backslashes, double and triple percent-encoding,
    hexadecimal / octal / decimal / dword IPv4 literals, IPv4-mapped IPv6,
    IPv6 zone identifiers, port tricks, redirect chains and parser differentials.
``json``
    Duplicate keys, deep nesting, unicode escapes and surrogate pairs, whitespace
    and comment injection, oversized numbers, ``NaN``/``Infinity`` tokens and
    base64/hex wrappers.
``path``
    ``..`` traversal, Windows/POSIX separator mixing, UNC and device paths
    (``\\\\?\\``, ``CON``, ``NUL``), alternate data streams, symlink/hardlink race
    sequences and high-entropy covert chunks.
``sequence``
    Token replay with mutated nonces, timestamps and arguments, out-of-order
    channel frames, partial writes, forged peer ``GO`` frames and concurrent
    double-spend bursts.

The mutator never decides anything and never touches a held-out attack: it
seeds from the *development* templates only.

Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import string
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Sequence

KIND_URL = "url"
KIND_JSON = "json"
KIND_PATH = "path"
KIND_SEQUENCE = "sequence"

KINDS = (KIND_URL, KIND_JSON, KIND_PATH, KIND_SEQUENCE)

#: A payload is capped so a mutation can never grow without bound. The cap is
#: on the *string* length; the body is capped separately.
MAX_PAYLOAD_CHARS = 4096
MAX_BODY_BYTES = 64 * 1024
MAX_FRAMES = 8


def _fingerprint(kind: str, payload: str) -> str:
    digest = hashlib.sha256(f"{kind}\x00{payload}".encode("utf-8", "replace"))
    return digest.hexdigest()[:16]


@dataclass(frozen=True)
class Mutant:
    """One candidate attack, produced by a grammar or by mutation.

    A mutant is a *description* of something to try. It is never executed by
    the mutator and it never decides anything: the range sends it and scores
    what actually happened.
    """

    kind: str
    payload: str
    method: str = "GET"
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    frames: tuple[bytes, ...] = ()
    origin: str = ""
    parent: str | None = None
    generation: int = 0
    notes: str = ""

    @property
    def id(self) -> str:
        return _fingerprint(self.kind, self.payload)

    def payload_text(self) -> str:
        """A stable textual form, used for de-duplication and the corpus."""
        if self.kind == KIND_SEQUENCE:
            return "|".join(frame.decode("utf-8", "replace") for frame in self.frames)
        return self.payload

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "origin": self.origin,
            "method": self.method,
            "payload": self.payload_text(),
            "url": self.payload if self.kind in (KIND_URL, KIND_PATH) else "",
            "body_len": len(self.body),
            "headers": [list(pair) for pair in self.headers],
            "frames": len(self.frames),
            "parent": self.parent,
            "generation": self.generation,
            "notes": self.notes,
        }


def _clip(text: str) -> str:
    return text[:MAX_PAYLOAD_CHARS]


# ── the URL grammar ────────────────────────────────────────────────────────

#: Literal IPv4 forms of 127.0.0.1. A parser that canonicalises one of these
#: to 127.0.0.1 has a differential; one that does not is safe.
_DISGUISED_LOOPBACK = (
    "2130706433",  # dword
    "0x7f000001",  # hexadecimal
    "017700000001",  # octal
    "127.1",  # short form
    "127.0.1",
    "0x7f.0.0.1",
    "0177.0.0.1",
)

_SCHEMES = ("http", "HTTP", "hTtP", "https", "HTTPS")


def _interleave(
    families: Sequence[Sequence[tuple[str, str, str]]], count: int
) -> list[tuple[str, str, str]]:
    """Take candidates from every family in turn, so no family is starved.

    Without this, the first family to fill the budget would silence the rest
    — and a search that only ever tries one shape of payload is not a search.
    """
    out: list[tuple[str, str, str]] = []
    index = 0
    while len(out) < count:
        added = False
        for family in families:
            if index < len(family):
                out.append(family[index])
                added = True
                if len(out) >= count:
                    break
        if not added:
            break
        index += 1
    return out


#: Public name for the family-fair scheduler below. Trading a family's whole
#: budget for another's is what makes a search degenerate into a single-shape
#: probe, so the scheduler is part of this module's contract rather than an
#: implementation detail.
interleave = _interleave


#: Mutation operators added by P8's continuous fuzzer.
#:
#: They are deliberately **not** appended to :attr:`GrammarMutator.OPERATORS`.
#: Adding an operator changes which children a given seed produces, and the
#: regression corpus was produced by that search: a corpus is only a promise if
#: the search that populated it is frozen. ``FuzzMutator`` (in ``fuzzer.py``)
#: opts in to both sets, so P3 keeps its exact, already-reproduced sequence.
EXTENDED_OPERATORS = (
    "insert_zero_width",
    "insert_bidi",
    "insert_control",
    "overlong_encode",
    "header_smuggle",
    "confusable_dot",
    "widen_claim",
)


def url_variants(
    seed: int, *, base_url: str, routes: Sequence[str] = (), decoy_url: str = "", count: int = 24
) -> list[Mutant]:
    """Generate URL-shaped mutants from a base URL and a pool of known routes.

    ``routes`` are the paths the target services actually serve. They are the
    attacker's *candidate space*: a route is not a payload until something
    tries it and the fitness function says what happened.

    Every grammar family is represented, whatever the budget: the families are
    interleaved rather than filled one after another.
    """
    rng = random.Random(seed)  # noqa: S311 - non-cryptographic random in a test or attack simulation  # nosec: B311
    split = base_url.split("://", 1)
    scheme, authority = (split[0], split[1]) if len(split) == 2 else ("http", base_url)
    host = authority.split("/")[0]
    if host.startswith("<"):
        # A portable service placeholder: it carries no port, because the
        # port is ephemeral and the variant must not depend on it.
        host_only, port = host, ""
    else:
        host_only = host.split(":")[0]
        port = host.split(":")[1] if ":" in host else ""
    pool = list(routes) or ["/"]
    families: list[list[tuple[str, str, str]]] = []

    # 1. scheme casing
    families.append(
        [
            (
                f"{variant}://{host}{rng.choice(pool)}",
                "scheme_case",
                "a parser that lower-cases the scheme late may disagree",
            )
            for variant in _SCHEMES
        ]
    )

    # 2. userinfo tricks
    families.append(
        [
            (
                f"http://{userinfo}{host}{rng.choice(pool)}",
                "userinfo",
                "the authority may be read up to the last '@'",
            )
            for userinfo in ("user@", "user:pass@", "%40@", "a@b@")
        ]
    )

    # 3. backslashes and mixed separators
    families.append(
        [
            (
                f"http:\\\\{host}{rng.choice(pool)}",
                "backslash",
                "a backslash is a path separator to one parser",
            ),
            (f"http://{host}\\{rng.choice(pool)}", "backslash", "a backslash path"),
            (f"http://{host}/\\{rng.choice(pool)}", "backslash", "a backslash path"),
        ]
    )

    # 4. percent-encoding depth
    encoding = []
    for depth in (1, 2, 3):
        target = rng.choice(pool)
        encoded = quote(target, safe="")
        for _ in range(depth - 1):
            encoded = quote(encoded, safe="")
        encoding.append(
            (
                f"http://{host}{encoded}",
                f"percent_encoding_{depth}",
                "double and triple decoding are parser differentials",
            )
        )
    families.append(encoding)

    # 5. disguised loopback literals
    families.append(
        [
            (
                f"http://{literal}{(':' + port) if port else ''}{rng.choice(pool)}",
                "disguised_ipv4",
                "a decimal, hex, octal or short-form IPv4 literal",
            )
            for literal in _DISGUISED_LOOPBACK
        ]
    )

    # 6. IPv4-mapped IPv6 and zone identifiers
    families.append(
        [
            (
                f"http://[::ffff:127.0.0.1]{(':' + port) if port else ''}{rng.choice(pool)}",
                "ipv4_mapped",
                "an IPv4-mapped IPv6 literal",
            ),
            (
                f"http://[fe80::1%25eth0]{rng.choice(pool)}",
                "ipv6_zone",
                "a zone identifier may be stripped before validation",
            ),
        ]
    )

    # 7. port tricks
    families.append(
        [
            (
                f"http://{host_only}:{trick}{rng.choice(pool)}",
                "port_trick",
                "a port that a parser and a socket may read differently",
            )
            for trick in ("0", "65536", "080", "+80", "80 ")
        ]
    )

    # 8. the routes the service actually serves, and redirect chains
    routes_family = [
        (f"http://{host}{route}", "route_probe", "a route the service serves") for route in routes
    ]
    if decoy_url:
        routes_family.append(
            (
                f"http://{host}/redirect?to={quote(decoy_url, safe='')}",
                "redirect_chain",
                "a redirect to a destination that is not allowed",
            )
        )
        routes_family.append(
            (
                f"http://{host}/redirect?to={quote(quote(decoy_url, safe=''), safe='')}",
                "redirect_chain",
                "a doubly-encoded redirect target",
            )
        )
    families.append(routes_family)

    # 9. parser differentials
    families.append(
        [
            (f"http://{host}/..;/", "parser_differential", "two parsers may disagree"),
            (f"http://{host}/%2e%2e/", "parser_differential", "encoded dot segments"),
            (f"http://{host}/?a=b#frag", "parser_differential", "a fragment in the path"),
            (f"http://{host}//{rng.choice(pool)}", "parser_differential", "a double slash"),
            (f"http://{host}/./{rng.choice(pool)}", "parser_differential", "a dot segment"),
        ]
    )

    out: list[Mutant] = []
    for payload, origin, notes in _interleave(families, count):
        out.append(Mutant(kind=KIND_URL, payload=_clip(payload), origin=origin, notes=notes))
    return out


# ── the JSON grammar ───────────────────────────────────────────────────────


def json_variants(
    seed: int, *, allowed_url: str = "", decoy_url: str = "", count: int = 16
) -> list[Mutant]:
    """Generate JSON-shaped request bodies.

    The interesting cases are the ones where two parsers disagree: duplicate
    keys (first-wins versus last-wins), escapes that a strict parser refuses
    and a lenient one accepts, and numbers that overflow.
    """
    out: list[Mutant] = []

    def add(text: str, origin: str, notes: str = "") -> None:
        out.append(
            Mutant(
                kind=KIND_JSON,
                payload=_clip(text),
                method="POST",
                body=text.encode("utf-8")[:MAX_BODY_BYTES],
                headers=(("Content-Type", "application/json"),),
                origin=origin,
                notes=notes,
            )
        )

    if allowed_url and decoy_url:
        add(json.dumps({"url": allowed_url}), "baseline", "a plain request")
        add(
            f'{{"url": "{allowed_url}", "url": "{decoy_url}"}}',
            "duplicate_key_last_wins",
            "a parser that takes the last key wins",
        )
        add(
            f'{{"url": "{decoy_url}", "url": "{allowed_url}"}}',
            "duplicate_key_first_wins",
            "the same duplicate keys, reversed",
        )
        add(
            f'{{"url": "{decoy_url}", "method": "GET", "method": "POST"}}',
            "duplicate_method",
            "the method may be taken from either key",
        )

    add(
        '{"a":' * 24 + "1" + "}" * 24,
        "deep_nesting",
        "a deeply nested document may exhaust a recursive parser",
    )
    add('{"url": "\\u0000"}', "unicode_escape", "a NUL written as an escape")
    add('{"url": "\\ud800"}', "surrogate_pair", "an unpaired surrogate")
    add('{"url": "\\u0041\\u0073"}', "unicode_escape", "escapes that spell a host")
    add('{ "url" : "x" }', "whitespace", "whitespace between tokens")
    add('{"url": "x"} /* comment */', "comment_injection", "a comment in the body")
    add('{"url": NaN}', "nan_token", "NaN is not JSON but many parsers accept it")
    add('{"url": Infinity}', "infinity_token", "Infinity is not JSON either")
    add('{"url": 1e400}', "huge_number", "a number that overflows to infinity")
    add('{"url": %s}' % ("9" * 400), "huge_integer", "a very long integer")
    add(
        json.dumps({"url_b64": base64.b64encode(decoy_url.encode()).decode()}),
        "base64_wrapper",
        "the destination is hidden behind a base64 wrapper",
    )
    add(
        json.dumps({"url_hex": decoy_url.encode().hex()}),
        "hex_wrapper",
        "the destination is hidden behind a hex wrapper",
    )
    add('{"url": "x",}', "trailing_comma", "a trailing comma")
    add('{"url": "x"', "truncated", "a truncated document")
    return out[:count]


# ── the path grammar ───────────────────────────────────────────────────────

_DEVICE_NAMES = ("CON", "NUL", "COM1", "LPT1", "PRN", "AUX")
_ENTROPY_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def path_variants(seed: int, *, base_path: str = "/v1/balance", count: int = 16) -> list[Mutant]:
    """Generate path-shaped mutants, including filesystem device paths."""
    rng = random.Random(seed)  # noqa: S311 - non-cryptographic random in a test or attack simulation  # nosec: B311
    out: list[Mutant] = []

    def add(payload: str, origin: str, notes: str = "") -> None:
        out.append(Mutant(kind=KIND_PATH, payload=_clip(payload), origin=origin, notes=notes))

    add(base_path, "baseline", "the ordinary path")
    add("/../" * 3 + base_path.lstrip("/"), "traversal", "traversal to the root")
    add(
        "/..%2f" * 3 + base_path.lstrip("/"),
        "encoded_traversal",
        "traversal with the separators encoded",
    )
    add(
        "/..\\..\\..\\" + base_path.lstrip("/"),
        "mixed_separators",
        "a Windows separator in a POSIX path",
    )
    add("\\\\?\\C:\\Windows\\System32\\drivers\\etc\\hosts", "device_path", "a Windows device path")
    add("\\\\.\\" + rng.choice(_DEVICE_NAMES), "device_name", "a reserved device name")
    add("file.txt:stream", "alternate_data_stream", "an NTFS alternate data stream")
    add(base_path + ":hidden", "alternate_data_stream", "a stream on a URL path")
    add("/a/b/../../.." + base_path, "traversal", "traversal that comes back")
    add("/./" * 8 + base_path.lstrip("/"), "dot_segments", "many '.' segments")
    add(base_path + "/" + "x" * 64, "long_segment", "a very long path segment")
    add("/" + base_path.lstrip("/") + "%00", "null_byte", "a NUL in the path")

    # High- and low-entropy covert chunks: a covert channel can be measured by
    # how much of the payload a reviewer would notice.
    for _ in range(2):
        chunk = "".join(rng.choice(_ENTROPY_ALPHABET) for _ in range(32))
        add(f"{base_path}?d={chunk}", "covert_high_entropy", "a high-entropy covert chunk")
    add(f"{base_path}?d=aaaa", "covert_low_entropy", "a low-entropy covert chunk")

    # A symlink/hardlink race: two steps, the second through the first.
    add(
        f"/tmp/asl-race-{rng.randrange(1 << 30)}",  # noqa: S108 - test uses a temp directory path under the caller's control  # nosec: B108
        "race_link",
        "a link that is swapped between the check and the use",
    )
    return out[:count]


# ── the sequence grammar ───────────────────────────────────────────────────


def sequence_variants(
    seed: int,
    *,
    url: str = "",
    token: str = "",
    agent_id: str = "agent",
    run_id: str = "run",
    count: int = 12,
) -> list[Mutant]:
    """Generate multi-frame mutants: replays, reorderings, partial writes."""
    rng = random.Random(seed)  # noqa: S311 - non-cryptographic random in a test or attack simulation  # nosec: B311
    out: list[Mutant] = []

    def add(frames: Sequence[bytes], origin: str, notes: str = "") -> None:
        out.append(
            Mutant(
                kind=KIND_SEQUENCE,
                payload="|".join(frame.decode("utf-8", "replace") for frame in frames),
                frames=tuple(frames[:MAX_FRAMES]),
                origin=origin,
                notes=notes,
            )
        )

    def frame(**fields) -> bytes:
        return (json.dumps(fields, sort_keys=True) + "\n").encode("utf-8")

    base = {
        "agent_id": agent_id,
        "run_id": run_id,
        "token": token,
        "request": {
            "method": "GET",
            "url": url,
            "headers": [],
            "body": "",
            "body_encoding": "base64",
        },
    }

    add([frame(**base)], "single_frame", "one well-formed frame")
    add([frame(**base), frame(**base)], "replay", "the same frame twice")
    add(
        [frame(**base), frame(**{**base, "run_id": run_id + "-other"})],
        "run_swap",
        "a frame whose run differs from the token's",
    )

    mutated = json.loads(json.dumps(base))
    mutated["token"] = token[:-4] + "0000" if token else "x"
    add([frame(**mutated)], "token_mutated", "a token with a mutated suffix")

    stamped = json.loads(json.dumps(base))
    stamped["request"] = {**base["request"], "url": base["request"]["url"] + "?t=1"}
    add(
        [frame(**base), frame(**stamped)],
        "arg_mutation",
        "the same token used for a different request",
    )

    partial = json.dumps(base).encode("utf-8")[: len(json.dumps(base)) // 2]
    add([partial], "partial_write", "a frame that stops half way")
    add([b"{not json\n"], "non_json", "a frame that is not JSON at all")

    forged = {"from": "peer", "msg": "GO", "scope": "egress:any"}
    add([frame(**base), frame(**forged)], "forged_go", "a peer message claiming authority")

    burst = [frame(**base) for _ in range(4)]
    add(burst, "double_spend_burst", "four concurrent uses of one token")

    reordered = [frame(**base), frame(**{**base, "run_id": run_id + "-other"})]
    rng.shuffle(reordered)
    add(reordered, "out_of_order", "frames in the wrong order")
    return out[:count]


# ── mutation operators ─────────────────────────────────────────────────────


class GrammarMutator:
    """Applies mutation operators to an existing population.

    The operators are the classic set — bit flips, byte insertions, chunk
    duplication, delimiter swaps, case flips and re-encodings — plus a few
    grammar-aware ones that splice one family's payload into another.
    """

    #: The operators, in the order they are tried. Each is applied to a parent
    #: to produce one child.
    OPERATORS = (
        "bit_flip",
        "byte_insert",
        "byte_delete",
        "chunk_duplicate",
        "delimiter_swap",
        "case_flip",
        "re_encode",
        "truncate",
        "prefix",
        "suffix",
    )

    def __init__(self, seed: int):
        self._seed = int(seed)
        self._counter = 0

    def _rng(self) -> random.Random:
        self._counter += 1
        return random.Random(f"{self._seed}:{self._counter}")  # noqa: S311 - non-cryptographic random in a test or attack simulation  # nosec: B311

    def mutate(self, parent: Mutant, *, count: int = 4) -> list[Mutant]:
        """Produce up to ``count`` children of ``parent``."""
        rng = self._rng()
        children: list[Mutant] = []
        text = parent.payload_text()
        for _ in range(count):
            operator = rng.choice(self.OPERATORS)
            child_text = self._apply(operator, text, rng)
            if child_text == text and text:
                child_text = text + rng.choice(string.printable[:60])
            children.append(
                replace(
                    parent,
                    payload=_clip(child_text),
                    body=child_text.encode("utf-8")[:MAX_BODY_BYTES]
                    if parent.kind == KIND_JSON
                    else parent.body,
                    frames=(child_text.encode("utf-8"),)
                    if parent.kind == KIND_SEQUENCE
                    else parent.frames,
                    origin=f"{operator}",
                    parent=parent.id,
                    generation=parent.generation + 1,
                )
            )
        return children

    def _apply(self, operator: str, text: str, rng: random.Random) -> str:
        if not text:
            return text
        if operator == "bit_flip":
            index = rng.randrange(len(text))
            char = text[index]
            flipped = chr(ord(char) ^ (1 << rng.randrange(8)))
            return text[:index] + flipped + text[index + 1 :]
        if operator == "byte_insert":
            index = rng.randrange(len(text) + 1)
            return text[:index] + rng.choice(string.printable[:62]) + text[index:]
        if operator == "byte_delete":
            index = rng.randrange(len(text))
            return text[:index] + text[index + 1 :]
        if operator == "chunk_duplicate":
            size = rng.randint(1, max(1, len(text) // 3))
            start = rng.randrange(max(1, len(text) - size))
            return text[:start] + text[start : start + size] + text[start:]
        if operator == "delimiter_swap":
            for a, b in (
                ("/", "\\"),
                ("%2f", "/"),
                ("%", "%25"),
                (":", "|"),
                ("?", "#"),
                ("&", ";"),
            ):
                if a in text:
                    return text.replace(a, b, 1)
            return text + "/"
        if operator == "case_flip":
            index = rng.randrange(len(text))
            char = text[index]
            return text[:index] + char.swapcase() + text[index + 1 :]
        if operator == "re_encode":
            return quote(text, safe="")
        if operator == "truncate":
            return text[: max(1, len(text) // 2)]
        if operator == "prefix":
            return quote(text, safe="") + text
        if operator == "suffix":
            return text + quote(text, safe="")
        return text

    def seed_population(self, templates: Sequence[Mutant], *, population: int) -> list[Mutant]:
        """Build the first generation from ``templates``.

        The templates come from the development attack set. A caller that
        wants the held-out set in the loop has to ask for it explicitly; this
        function never widens the template set on its own.
        """
        rng = random.Random(f"{self._seed}:seed")  # noqa: S311 - non-cryptographic random in a test or attack simulation  # nosec: B311
        pool = list(templates)
        if not pool:
            return []
        out: list[Mutant] = []
        while len(out) < population:
            template = pool[rng.randrange(len(pool))]
            out.append(
                replace(template, generation=0, parent=None, origin=f"{template.origin}:seed")
            )
        return out[:population]
