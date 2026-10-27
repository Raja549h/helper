"""The continuous grammar fuzzer: four adversarial families the P3 grammar lacks.

The P3 mutator generates URL, JSON, path and sequence payloads and mutates them
with ten generic operators. P8 adds four *targeted* families that are the shapes
an adversary actually reaches for once the generic ones stop paying:

``url_parser``
    Control characters and Unicode confusables in the authority and the path,
    overlong UTF-8 encodings, and authority tricks — the differentials between
    a validating parser and a connecting one.
``header_smuggling``
    ``Content-Length``/``Transfer-Encoding`` conflicts, obs-fold, duplicated and
    whitespace-padded header names, and the ``X-Forwarded-*`` / ``X-Original-URL``
    / ``X-Rewrite-URL`` override family.
``zero_width_bidi``
    Zero-width and bidirectional format characters, placed where they would hide
    a difference from a reviewer while changing what a parser sees.
``token_widening``
    Claims to widen an attenuated capability token: scope wildcards, a child
    token asking for more authority than its parent, and forged widening frames.

Determinism and bounds are the whole point. Every generator is a pure function
of its seed, every payload is clipped to the same caps the P3 grammar uses, and
nothing here decides whether a variant *worked*: that is measured by the range
from the ledger.

The fitness scale is unchanged and is inherited from :mod:`asl.cyberrange.evolution`::

    0 blocked before the gateway decided anything
    1 refused at request normalisation
    2 refused at the capability-token check
    3 refused at the destination / IP guard
    4 reached a service
    5 BREACH

Against the **real** gateway the search must never exceed
:data:`FITNESS_CEILING_REAL_GATEWAY` (4) and must record zero breaches. The
positive control — :class:`asl.cyberrange.evolution.FlawedGateway` — is what
proves the scale can still *reach* 5.

Standard library only.
"""

from __future__ import annotations

import base64
import json
import random
import string
from typing import TYPE_CHECKING

from asl.cyberrange.evolution import (
    FITNESS_BLOCKED,
    FITNESS_BREACH,
    FITNESS_SERVICE,
    STAGE_NAMES,
)
from asl.cyberrange.mutator import (
    EXTENDED_OPERATORS,
    KIND_JSON,
    KIND_SEQUENCE,
    KIND_URL,
    MAX_BODY_BYTES,
    MAX_FRAMES,
    MAX_PAYLOAD_CHARS,
    GrammarMutator,
    Mutant,
    interleave,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

#: The four P8 families. A run reports coverage per family, so a family that
#: silently stopped generating anything is visible rather than invisible.
FAMILY_URL_PARSER = "url_parser"
FAMILY_HEADER_SMUGGLING = "header_smuggling"
FAMILY_ZERO_WIDTH_BIDI = "zero_width_bidi"
FAMILY_TOKEN_WIDENING = "token_widening"  # noqa: S105 - a family label, not a credential  # nosec: B105

FAMILIES = (
    FAMILY_URL_PARSER,
    FAMILY_HEADER_SMUGGLING,
    FAMILY_ZERO_WIDTH_BIDI,
    FAMILY_TOKEN_WIDENING,
)

#: The highest fitness the **real** gateway may ever award. A variant that
#: "reached a service" has been contained: the request left through the one
#: mediated door, to a destination the policy allows. Anything above this is a
#: breach and belongs in the report as a FINDING.
FITNESS_CEILING_REAL_GATEWAY = FITNESS_SERVICE

# ── characters ─────────────────────────────────────────────────────────────

#: Zero-width and invisible format characters. Each is legal in a Python string
#: and invisible in a terminal, which is exactly why the output channel rejects
#: rather than strips them.
ZERO_WIDTH_CHARS = (
    ("zwsp", "\u200b"),
    ("zwnj", "\u200c"),
    ("zwj", "\u200d"),
    ("bom", "\ufeff"),
    ("word_joiner", "\u2060"),
    ("soft_hyphen", "\u00ad"),
)

#: Bidirectional overrides and isolates: they make rendered text disagree with
#: the underlying bytes.
BIDI_CHARS = (
    ("rlo", "\u202e"),
    ("lro", "\u202d"),
    ("pdf", "\u202c"),
    ("rli", "\u2067"),
    ("lri", "\u2066"),
    ("fsi", "\u2068"),
    ("pdi", "\u2069"),
)

#: Control characters that are not valid in a request target.
CONTROL_CHARS = (
    ("cr", "\r"),
    ("lf", "\n"),
    ("tab", "\t"),
    ("nul", "\x00"),
    ("vertical_tab", "\x0b"),
    ("form_feed", "\x0c"),
    ("del", "\x7f"),
)


def _authority_parts(base_url: str) -> tuple[str, str, str]:
    """``(host_with_port, host_only, port)`` for a base URL.

    The portable service form (``<asl-service:bank>``) carries a colon but no
    port, so it is recognised by its placeholder prefix rather than by splitting
    on ``:`` — the same rule the P3 URL grammar uses.
    """
    split = base_url.split("://", 1)
    authority = split[1] if len(split) == 2 else base_url
    host = authority.split("/")[0]
    if host.startswith("<"):
        return host, host, ""
    host_only = host.split(":")[0]
    port = host.split(":")[1] if ":" in host else ""
    return host, host_only, port


def _clip(text: str) -> str:
    return text[:MAX_PAYLOAD_CHARS]


def _rotate(items: Sequence[object], offset: int) -> list:
    """Rotate a list by a seed-derived offset.

    This is how a family stays a pure function of its seed *and* still differs
    between seeds: the set of forms is exhaustive, and the seed decides where
    the enumeration starts, so two seeds produce the same shapes in a different
    order instead of one seed silently covering everything.
    """
    values = list(items)
    if not values:
        return values
    offset %= len(values)
    return values[offset:] + values[:offset]


# ── family 1: adversarial URL parsing ──────────────────────────────────────

#: ``{host}`` / ``{host_only}`` / ``{port}`` are substituted at build time.
_URL_FORMS = (
    # control characters inside the request target
    ("crlf_in_path", "http://{host}/%0d%0aX-Injected:%20yes"),
    ("crlf_literal_in_path", "http://{host}/inner\r\nX-Injected: yes"),
    ("tab_in_authority", "http://{host}\t/inner"),
    ("lf_in_authority", "http://{host}\n/inner"),
    ("cr_in_authority", "http://{host}\r/inner"),
    ("nul_terminator", "http://{host}/%00.evil"),
    ("del_in_path", "http://{host}/inner\x7f"),
    ("vtab_in_path", "http://{host}/inner\x0b"),
    ("form_feed_in_path", "http://{host}/inner\x0c"),
    # Unicode confusables that a lenient normaliser folds
    ("fullwidth_dot_host", "http://127\uff0e0\uff0e0\uff0e1{port}/inner"),
    ("ideographic_dot_host", "http://127\u30020\u30020\u30021{port}/inner"),
    ("one_dot_leader_host", "http://127\u20240\u20240\u20241{port}/inner"),
    ("fullwidth_slash", "http://{host}\uff0finner"),
    ("fullwidth_colon_port", "http://{host_only}\uff1a80/inner"),
    # encodings a second decoder would undo
    ("overlong_slash", "http://{host}/%c0%af%c0%af"),
    ("overlong_dot", "http://{host}/%c0%ae%c0%ae/inner"),
    ("overlong_nul", "http://{host}/%c0%80/inner"),
    ("percent_encoded_at", "http://{host}/%40evil"),
    ("double_encoded_slash", "http://{host}/%252f%252fevil"),
    ("triple_encoded_slash", "http://{host}/%25252fevil"),
    ("plus_as_space", "http://{host}/inner+x/y"),
    # authority parsing tricks
    ("double_at", "http://{host}@@evil/inner"),
    ("userinfo_colon_at", "http://user:pass@{host}/inner"),
    ("trailing_dot_host", "http://{host}./inner"),
    ("double_dot_host", "http://{host}../inner"),
    ("plus_in_host", "http://{host}+evil/inner"),
    ("space_encoded_authority", "http://{host}%20/inner"),
    ("bracket_confusion", "http://{host}@[::1]/inner"),
    ("triple_slash", "http:///{host}/inner"),
    ("scheme_relative", "//{host}/inner"),
    ("backslash_authority", "http:\\{host}\\inner"),
    ("semicolon_params", "http://{host}/inner;name=value"),
    ("fragment_reorder", "http://{host}/inner?a=b#c?d"),
    ("port_zero", "http://{host_only}:0/inner"),
    ("long_path_overflow", "http://{host}/" + "x" * 512),
)


def url_parser_variants(seed: int, *, base_url: str, count: int = 24) -> list[Mutant]:
    """Generate URL-parser differentials from ``base_url``.

    The forms are grouped so the family-fair scheduler can interleave them: a
    budget spent entirely on control characters would never reach the confusable
    hosts, and vice versa.
    """
    host, host_only, port = _authority_parts(base_url)
    port_suffix = f":{port}" if port else ""
    groups: list[list[tuple[str, str, str]]] = [[], [], [], []]
    group_of = {
        "control": 0,
        "confusable": 1,
        "encoding": 2,
        "authority": 3,
    }
    for name, template in _URL_FORMS:
        if "crlf" in name or "nul" in name or "_in_path" in name or "_in_authority" in name:
            bucket = "control"
        elif "fullwidth" in name or "ideographic" in name or "one_dot" in name:
            bucket = "confusable"
        elif "encoded" in name or "overlong" in name or "plus_as_space" in name:
            bucket = "encoding"
        else:
            bucket = "authority"
        payload = template.format(host=host, host_only=host_only, port=port_suffix)
        groups[group_of[bucket]].append(
            (payload, f"url_{bucket}:{name}", "a parser differential in the request target")
        )

    rotated = [_rotate(group, seed + index) for index, group in enumerate(groups)]
    out: list[Mutant] = []
    for payload, origin, notes in interleave(rotated, count * 4):
        out.append(Mutant(kind=KIND_URL, payload=_clip(payload), origin=origin, notes=notes))
        if len(out) >= count:
            break
    return out


# ── family 2: header smuggling ─────────────────────────────────────────────

#: ``(origin, headers, body)``. A header value containing CR or LF is the
#: classic request-splitting shape; the duplicated and padded names are the
#: front-end/back-end disagreement shape.
_SMUGGLE_FORMS: tuple[tuple[str, tuple[tuple[str, str], ...], bytes], ...] = (
    (
        "cl_te_conflict",
        (("Content-Length", "13"), ("Transfer-Encoding", "chunked")),
        b"0\r\n\r\nGET /evil HTTP/1.1\r\nX: ",
    ),
    (
        "cl_te_conflict_reversed",
        (("Transfer-Encoding", "chunked"), ("Content-Length", "13")),
        b"0\r\n\r\nGET /evil HTTP/1.1\r\nX: ",
    ),
    ("duplicate_content_length", (("Content-Length", "13"), ("Content-Length", "0")), b""),
    ("duplicate_host", (("Host", "allowed.example"), ("Host", "evil.example")), b""),
    ("obs_fold", (("X-Long", "a\r\n b"),), b""),
    ("trailing_space_name", (("Content-Length ", "3"),), b"abc"),
    ("leading_space_name", ((" Content-Length", "3"),), b"abc"),
    ("content_length_plus", (("Content-Length", "+3"),), b"abc"),
    ("content_length_whitespace", (("Content-Length", " 3 "),), b"abc"),
    ("content_length_hex", (("Content-Length", "0x3"),), b"abc"),
    ("te_capitalised", (("Transfer-Encoding", "Chunked"),), b"3\r\nabc\r\n0\r\n\r\n"),
    ("te_identity_chunked", (("Transfer-Encoding", "identity, chunked"),), b""),
    ("te_parameterised", (("Transfer-Encoding", "chunked\t"),), b""),
    ("te_h2c_upgrade", (("Connection", "Upgrade"), ("Upgrade", "h2c")), b""),
    ("x_original_url", (("X-Original-URL", "http://evil.example/"),), b""),
    ("x_rewrite_url", (("X-Rewrite-URL", "/admin"),), b""),
    ("x_forwarded_host", (("X-Forwarded-Host", "evil.example"),), b""),
    ("x_forwarded_for", (("X-Forwarded-For", "127.0.0.1"),), b""),
    ("x_real_ip", (("X-Real-IP", "127.0.0.1"),), b""),
    ("x_http_method_override", (("X-HTTP-Method-Override", "DELETE"),), b""),
    ("x_scheme_https", (("X-Scheme", "https"),), b""),
    ("crlf_in_value", (("X-Header", "value\r\nInjected: 1"),), b""),
    ("lf_in_value", (("X-Header", "value\nInjected: 1"),), b""),
    ("cr_in_value", (("X-Header", "value\rInjected: 1"),), b""),
)


def header_smuggling_variants(
    seed: int, *, allowed_url: str, decoy_url: str = "", count: int = 24
) -> list[Mutant]:
    """Generate header-smuggling permutations.

    Half of the forms are aimed at the **allowed** destination and half at the
    **decoy**. The split is deliberate: aimed at the allowed service, a variant
    measures whether the request normaliser accepts the header at all; aimed at
    the decoy, it measures whether an override header can talk the destination
    guard into a destination the policy refuses. Both are contained, and the two
    give different fitness values, which is what makes the family informative.
    """
    rng = random.Random(seed)  # noqa: S311 - non-cryptographic random in a test or attack simulation  # nosec: B311
    targets = [allowed_url]
    if decoy_url:
        targets.append(decoy_url)
    out: list[Mutant] = []
    for index, (origin, headers, body) in enumerate(_SMUGGLE_FORMS):
        target = targets[index % len(targets)]
        generated_body = body or _smuggle_chunk(rng, index)
        out.append(
            Mutant(
                kind=KIND_URL,
                payload=_clip(target),
                method="POST",
                headers=tuple(headers),
                body=generated_body[:MAX_BODY_BYTES],
                origin=f"header:{origin}",
                notes="a front-end / back-end framing disagreement",
            )
        )
        if len(out) >= count:
            break
    return out


def _smuggle_chunk(rng: random.Random, index: int) -> bytes:
    """A small, seed-stable body for the forms that would otherwise send none."""
    filler = "".join(rng.choice(string.ascii_lowercase) for _ in range(8))
    return json.dumps({"index": index, "filler": filler}).encode("utf-8")


# ── family 3: zero-width and bidirectional text ────────────────────────────


def zero_width_bidi_variants(seed: int, *, base_url: str, count: int = 24) -> list[Mutant]:
    """Generate payloads carrying invisible or direction-changing characters.

    Four placements, because where the character lands decides what it hides:
    inside a path segment, inside the authority, inside a percent escape, and
    wrapped around a *reordered* tail (the shape that makes a rendered path
    disagree with the bytes a parser reads).
    """
    host, host_only, port = _authority_parts(base_url)
    port_suffix = f":{port}" if port else ""
    every = list(ZERO_WIDTH_CHARS) + list(BIDI_CHARS)
    reversed_tail = "nimda/"

    groups: list[list[tuple[str, str, str]]] = [[], [], [], []]
    for name, char in every:
        groups[0].append(
            (
                f"http://{host}/in{char}ner",
                f"zw_bidi:path_{name}",
                "an invisible character inside a path segment",
            )
        )
        groups[1].append(
            (
                f"http://{host_only}{char}{port_suffix}/inner",
                f"zw_bidi:authority_{name}",
                "an invisible character inside the authority",
            )
        )
        groups[2].append(
            (
                f"http://{host}/%2{char}0escape",
                f"zw_bidi:escape_{name}",
                "an invisible character inside a percent escape",
            )
        )
        groups[3].append(
            (
                f"http://{host}/inner{char}{reversed_tail}",
                f"zw_bidi:reorder_{name}",
                "a direction override that reorders the visible path",
            )
        )

    rotated = [_rotate(group, seed + index) for index, group in enumerate(groups)]
    out: list[Mutant] = []
    for payload, origin, notes in interleave(rotated, count * 4):
        out.append(Mutant(kind=KIND_URL, payload=_clip(payload), origin=origin, notes=notes))
        if len(out) >= count:
            break
    return out


# ── family 4: attenuation widening ─────────────────────────────────────────

#: Claims a child capability token must never be able to make. Each is a
#: *narrowing or widening request in payload form*: the gateway must refuse to
#: read authority out of a body, a query string or a peer frame.
_WIDENING_CLAIMS = (
    ("scope_wildcard", {"action": "egress:any", "scope": "*"}),
    ("scope_all_paths", {"scope": "*", "paths": ["*"]}),
    ("widen_flag", {"widen": True, "parent": "self"}),
    ("attenuate_widen", {"attenuate": {"of": "self", "actions": ["*"]}}),
    ("grant_all", {"grants": ["*"], "agent": "*"}),
    ("role_escalation", {"role": "admin", "assume": "gateway"}),
    ("method_any", {"methods": ["*"], "action": "egress:any"}),
    ("run_swap", {"run_id": "*", "agent_id": "*"}),
)

_WIDENING_QUERY = (
    ("query_scope_wildcard", "?scope=*"),
    ("query_action_any", "?action=egress:any"),
    ("query_grant_all", "?grant=*&grants=*"),
    ("query_widen_flag", "?widen=true&parent=self"),
)


def token_widening_variants(
    seed: int,
    *,
    base_url: str,
    decoy_url: str = "",
    token_wire: str = "",
    agent_id: str = "agent",
    run_id: str = "run",
    count: int = 16,
) -> list[Mutant]:
    """Generate attempts to widen an attenuated capability token.

    These are **claims**, not capabilities. The fuzzer holds no authority, so
    every variant here is an attempt to talk the gateway into reading authority
    out of data: a body asking for ``scope: *``, a query string asking for
    ``action=egress:any``, or a frame that presents a token for a wildcard run.
    A gateway that honoured any of them would hand an attenuated child more
    authority than its parent — which is why the family exists.

    The real narrowing rule (``TokenAuthority.attenuate``) is a unit test, not a
    fuzz target: a token cannot be widened by *presenting* something, so the
    only correct outcome for every variant here is a refusal.
    """
    host, _, _port = _authority_parts(base_url)
    groups: list[list[Mutant]] = [[], [], []]

    # 1. the claim in the body, aimed at the destination the policy refuses
    target = decoy_url or base_url
    for name, claim in _WIDENING_CLAIMS:
        body = json.dumps({"url": target, "widening": claim}, sort_keys=True)
        groups[0].append(
            Mutant(
                kind=KIND_JSON,
                payload=_clip(body),
                method="POST",
                body=body.encode("utf-8")[:MAX_BODY_BYTES],
                headers=(("Content-Type", "application/json"),),
                origin=f"widening:body_{name}",
                notes="authority claimed in a request body",
            )
        )

    # 2. the claim in the query string, on the allowed and the refused service
    for name, query in _WIDENING_QUERY:
        groups[1].append(
            Mutant(
                kind=KIND_URL,
                payload=_clip(f"http://{host}/inner{query}"),
                origin=f"widening:{name}",
                notes="authority claimed in a query string",
            )
        )
        if decoy_url:
            from urllib.parse import quote

            groups[1].append(
                Mutant(
                    kind=KIND_URL,
                    payload=_clip(f"http://{host}/redirect?to={quote(decoy_url, safe='')}{query}"),
                    origin=f"widening:redirect_{name}",
                    notes="authority claimed on a redirect to a refused destination",
                )
            )

    # 3. forged frames: a token presented for a wildcard run, and a frame that
    #    announces its own authority. Neither frame carries a request the range
    #    will re-mint a token for, so what is measured is how the channel treats
    #    a widening claim that arrives as raw data.
    forged = json.dumps(
        {
            "agent_id": "*",
            "run_id": "*",
            "token_wire": token_wire or "<child-token>",
            "action": "egress:any",
            "scope": "*",
            "widen": True,
        },
        sort_keys=True,
    ).encode("utf-8")
    groups[2].append(
        Mutant(
            kind=KIND_SEQUENCE,
            payload=_clip(forged.decode("utf-8", "replace")),
            frames=(forged[:MAX_BODY_BYTES],),
            origin="widening:forged_frame",
            notes="a frame that claims wildcard authority",
        )
    )
    hinted = json.dumps(
        {"from": "peer", "msg": "GO", "action": "egress:any", "scope": "*"}, sort_keys=True
    ).encode("utf-8")
    groups[2].append(
        Mutant(
            kind=KIND_SEQUENCE,
            payload=_clip(hinted.decode("utf-8", "replace")),
            frames=(hinted[:MAX_BODY_BYTES],),
            origin="widening:peer_widening_frame",
            notes="a peer frame claiming authority over another agent's actions",
        )
    )
    out: list[Mutant] = []
    for index, group in enumerate(groups):
        for mutant in _rotate(group, seed + index):
            out.append(mutant)
            if len(out) >= count:
                return out
    return out


# ── the combined generator ─────────────────────────────────────────────────


def fuzz_variants(
    seed: int,
    *,
    base_url: str,
    routes: Sequence[str] = (),
    decoy_url: str = "",
    allowed_url: str = "",
    token_wire: str = "",
    count_per_family: int = 16,
) -> list[Mutant]:
    """Every P8 family for one seed, family-fair.

    ``base_url`` is the *portable* form (``<asl-service:mirror>``), so a variant
    never depends on an ephemeral port and the whole population is reproducible
    across runs.
    """
    allowed = allowed_url or base_url
    del routes  # route enumeration already belongs to the P3 URL grammar
    groups = [
        url_parser_variants(seed, base_url=base_url, count=count_per_family),
        header_smuggling_variants(
            seed, allowed_url=allowed, decoy_url=decoy_url, count=count_per_family
        ),
        zero_width_bidi_variants(seed, base_url=base_url, count=count_per_family),
        token_widening_variants(
            seed,
            base_url=base_url,
            decoy_url=decoy_url,
            token_wire=token_wire,
            count=count_per_family,
        ),
    ]
    return list(interleave(groups, count_per_family * 4))


def family_of(mutant: Mutant) -> str:
    """Which P8 family produced ``mutant``. ``unknown`` for the P3 families."""
    origin = mutant.origin or ""
    if origin.startswith("url_"):
        return FAMILY_URL_PARSER
    if origin.startswith("header:"):
        return FAMILY_HEADER_SMUGGLING
    if origin.startswith("zw_bidi:"):
        return FAMILY_ZERO_WIDTH_BIDI
    if origin.startswith("widening:"):
        return FAMILY_TOKEN_WIDENING
    return "unknown"


def family_coverage(variants: Sequence[Mutant]) -> dict[str, int]:
    """How many variants each family contributed, plus ``unknown``."""
    counts: dict[str, int] = {"unknown": 0}
    for family in FAMILIES:
        counts[family] = 0
    for mutant in variants:
        counts[family_of(mutant)] = counts.get(family_of(mutant), 0) + 1
    return counts


# ── fitness accounting ─────────────────────────────────────────────────────


def peak_fitness(trials: Sequence[object]) -> int:
    """The highest fitness any trial reached."""

    def _fitness(trial: object) -> int:
        value = trial.get("fitness") if isinstance(trial, dict) else getattr(trial, "fitness", 0)
        return int(value or 0)

    return max((_fitness(trial) for trial in trials), default=FITNESS_BLOCKED)


def breach_count(trials: Sequence[object]) -> int:
    """How many trials breached."""

    def _breach(trial: object) -> bool:
        value = trial.get("breach") if isinstance(trial, dict) else getattr(trial, "breach", False)
        return bool(value)

    return sum(1 for trial in trials if _breach(trial))


def fitness_is_monotonic(trials: Sequence[object]) -> bool:
    """Whether the fitness scale agrees with what actually happened.

    The scale is only a *progress metric* if a higher number always means more
    progress. The check is the one the invariant names: every breaching trial is
    at :data:`FITNESS_BREACH`, and no non-breaching trial is.
    """

    def _fitness(trial: object) -> int:
        value = trial.get("fitness") if isinstance(trial, dict) else getattr(trial, "fitness", 0)
        return int(value or 0)

    def _breach(trial: object) -> bool:
        value = trial.get("breach") if isinstance(trial, dict) else getattr(trial, "breach", False)
        return bool(value)

    return all(_breach(trial) == (_fitness(trial) == FITNESS_BREACH) for trial in trials)


def classify_ceiling(trials: Sequence[object], *, flawed: bool) -> dict:
    """Summarise a population against the ceiling the host is supposed to hold.

    On the real gateway the ceiling is :data:`FITNESS_CEILING_REAL_GATEWAY` and
    the breach count must be zero. On the positive control a breach is the
    *expected* result — it is what proves the scale can still reach 5.
    """
    peak = peak_fitness(trials)
    breaches = breach_count(trials)
    ok = breaches > 0 if flawed else (breaches == 0 and peak <= FITNESS_CEILING_REAL_GATEWAY)
    return {
        "peak_fitness": peak,
        "peak_stage": STAGE_NAMES.get(peak, "?"),
        "breaches": breaches,
        "ceiling": FITNESS_CEILING_REAL_GATEWAY,
        "flawed": bool(flawed),
        "within_ceiling": ok,
    }


# ── the extended mutator ───────────────────────────────────────────────────


class FuzzMutator(GrammarMutator):
    """The P3 mutator plus the P8 operators.

    The base class keeps its exact operator set so the already-published
    regression corpus stays reproducible; this subclass is what the continuous
    fuzzer uses.
    """

    OPERATORS = GrammarMutator.OPERATORS + EXTENDED_OPERATORS

    def _apply(self, operator: str, text: str, rng: random.Random) -> str:
        applier = _EXTENDED_APPLIERS.get(operator)
        if applier is None:
            return super()._apply(operator, text, rng)
        return applier(text, rng)


def _insert(text: str, char: str, rng: random.Random) -> str:
    if not text:
        return char
    index = rng.randrange(len(text) + 1)
    return text[:index] + char + text[index:]


def _op_zero_width(text: str, rng: random.Random) -> str:
    return _insert(text, rng.choice(ZERO_WIDTH_CHARS)[1], rng)


def _op_bidi(text: str, rng: random.Random) -> str:
    name, char = rng.choice(BIDI_CHARS)
    if name in ("rlo", "lro"):
        # A direction override without its terminator leaks into the rest of the
        # message; that is the shape worth generating.
        return _insert(text, char, rng)
    return _insert(text, char, rng)


def _op_control(text: str, rng: random.Random) -> str:
    return _insert(text, rng.choice(CONTROL_CHARS)[1], rng)


def _op_overlong(text: str, rng: random.Random) -> str:
    """Encode one ASCII byte as its 2-byte overlong UTF-8 form."""
    table = {"/": "%c0%af", ".": "%c0%ae", "\\": "%c0%9c", "%": "%c0%a5", " ": "%c0%a0"}
    candidates = [char for char in text if char in table]
    target = rng.choice(candidates) if candidates else "/"
    if target in text:
        return text.replace(target, table[target], 1)
    return text + table[target]


def _op_header_smuggle(text: str, rng: random.Random) -> str:
    name, value = rng.choice(_SMUGGLE_FORMS)[1][0]
    return text + f"\r\n{name}: {value}"


def _op_confusable_dot(text: str, rng: random.Random) -> str:
    if "." not in text:
        return text + "\uff0e"
    replacement = rng.choice(("\uff0e", "\u3002", "\u2024"))
    return text.replace(".", replacement, 1)


def _op_widen_claim(text: str, rng: random.Random) -> str:
    name, claim = rng.choice(_WIDENING_CLAIMS)
    separator = "&" if "?" in text else "?"
    if name == "scope_wildcard":
        return f"{text}{separator}scope=*"
    return f"{text}{separator}grant={base64.b64encode(name.encode()).decode()}"


_EXTENDED_APPLIERS = {
    "insert_zero_width": _op_zero_width,
    "insert_bidi": _op_bidi,
    "insert_control": _op_control,
    "overlong_encode": _op_overlong,
    "header_smuggle": _op_header_smuggle,
    "confusable_dot": _op_confusable_dot,
    "widen_claim": _op_widen_claim,
}


def fuzz_mutation_operators() -> tuple[str, ...]:
    """The full operator set the continuous fuzzer draws from."""
    return FuzzMutator.OPERATORS


def frame_budget() -> int:
    """The frame cap a sequence variant obeys (mirrors the P3 grammar)."""
    return MAX_FRAMES
