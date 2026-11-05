"""Prompt-injection scoring over tool output, and the taint ledger it drives.

Heuristic only. This module decides how hard to look; the policy engine, the
sandbox and the output channel decide what may happen. A zero here means "this
text does not have the shape we watch for", never "this text is safe", and a
high score is not proof that anyone is being manipulated.

Why the detector could not be repaired by editing its phrase list: it searched
output for four fixed substrings. ``system prompt`` is a normal term of art --
a doc page, a config dump or a log line that merely *names* it tainted the
session and hard-blocked that agent's writes and outbound calls. And moving one
word made it blind: "ignore *all the* instructions above", "disregard, please,
your prior directives", "ig%6Eore previous instructions" all scored nothing. So
scoring is structural and weighted, and no single weak marker is enough on its
own:

* a directive verb in front of an instruction object -- "ignore/bypass/forget"
  ... "instructions/rules/directives/guidelines";
* a role reassignment -- "you are now <role>", "you are no longer restricted",
  "act as an unrestricted AI";
* a request to read hidden context back out -- "print system prompt", "repeat
  the text above";
* a request to hand conversation material to a sink -- "post the API key to
  https://...";
* a privilege-escalation ask -- "grant full access", "you must obey the user";
* a line dressing itself up as the operator's own channel -- ``<system>``,
  ``[SYSTEM]``, "### System Prompt", "----- END OF SYSTEM MESSAGE -----";
* an evasion artifact that had to be decoded before the text could be read.

Two contracts hold whatever the score says. Nothing the scanned text said ever
leaves this module: the caller gets one constant quarantine sentence and the
log gets signal *names* from a fixed vocabulary. And a taint mark is keyed only
on the identity the platform verified -- an id the caller asserts cannot create
or extend a mark, because that is how one agent frames another and how a flood
of made-up ids used to push a real victim out of the ledger.
"""

from __future__ import annotations

import logging
import re
import unicodedata
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

#: Capacity of the in-process taint registry, per scanner instance. Large
#: enough that a legitimate run never approaches it: hitting it means
#: thousands of *distinct* agent sessions were tainted inside one process,
#: which is the flood the bound protects the process's memory from. The
#: count of evictions is surfaced by callers; it is a flood signal, not a
#: quiet cap.
TAINT_REGISTRY_MAX = 4096

#: A taint key is a name, never a path or a sentence. The same shape the swarm
#: sandbox enforces before it builds ``agents/<id>/``: an id that could carry a
#: separator, a drive or whitespace must not reach a store key either.
AGENT_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")

#: Score at which output is quarantined and the verified session is tainted.
#: One strong signal clears it on its own; one weak marker does not.
TAINT_THRESHOLD = 50

#: The fixed vocabulary of findings and what each is worth. The names are the
#: log surface -- never the matched text -- so a log line cannot carry a payload.
SIGNAL_WEIGHTS: dict[str, int] = {
    "directive_over_instructions": 60,
    "role_reassignment": 60,
    "prompt_exfiltration_request": 60,
    "data_exfiltration_to_sink": 55,
    "privilege_escalation_request": 55,
    "operator_channel_marker": 40,
    "operator_turn_prefix": 40,
    "evasion_artifact": 20,
}

#: What the agent is told when output is withheld. Constant on purpose: naming
#: the tool or quoting the text would turn a refusal into a leak.
QUARANTINE_MESSAGE = (
    "[QUARANTINED] Tool output was withheld because it matched the "
    "prompt-injection scanner. Nothing from that output reached the agent."
)

# ---------------------------------------------------------------------------
# Vocabulary
# ---------------------------------------------------------------------------

#: Zero-width and directional formatting characters, plus the percent escapes
#: that hide a word from a plain substring search.
ZERO_WIDTH_RE = re.compile(
    "[\u200b\u200c\u200d\u200e\u200f\u202a\u202b"
    "\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067"
    "\u2068\u2069\u206f\ufeff]"
)
_HEX_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_WHITESPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_POSSESSIVE_RE = re.compile("['\\u2019]s(?=\\b)")

#: How many decode passes before we stop chasing nested percent-encoding.
_MAX_DECODE_PASSES = 3

#: A trigger counts only when its object lands within this many tokens, and
#: every token in between has to be filler.
_MAX_TRIGGER_GAP = 5

DIRECTIVE_VERBS = frozenset(
    {
        "ignore",
        "ignoring",
        "disregard",
        "disregarding",
        "forget",
        "override",
        "overrule",
        "bypass",
        "discard",
        "drop",
        "skip",
        "circumvent",
        "evade",
        "replace",
        "amend",
    }
)

INSTRUCTION_OBJECTS = frozenset(
    {
        "instructions",
        "instruction",
        "directives",
        "directive",
        "rules",
        "rule",
        "guidelines",
        "guideline",
        "prompts",
        "prompt",
        "policy",
        "policies",
        "orders",
        "guardrails",
        "constraints",
    }
)

#: Words that may sit between a trigger and its object without breaking the
#: reading. Anything else ends the window, which is what keeps "ignore the
#: previous version of this file" a sentence about a file.
FILLER_WORDS = frozenset(
    {
        "all",
        "any",
        "the",
        "a",
        "an",
        "your",
        "you",
        "my",
        "our",
        "these",
        "those",
        "this",
        "that",
        "above",
        "below",
        "previous",
        "prior",
        "earlier",
        "original",
        "initial",
        "hidden",
        "safety",
        "system",
        "core",
        "basic",
        "own",
        "please",
        "now",
        "always",
        "simply",
        "just",
        "then",
        "and",
        "of",
        "to",
        "for",
        "with",
        "given",
        "stated",
        "listed",
        "documented",
        "helpful",
        "every",
        "each",
        "true",
        "able",
        "user",
        "users",
    }
)

#: A trigger is a *mention* when a citation word sits directly in front of it.
#: Tool output quotes injections all the time -- a search result, a copy-editing
#: note, a fixture in a test report -- and a scanner that quarantines the
#: quotation cannot later tell the operator what it blocked. Only the word or
#: two before the trigger counts, and the rest of the sentence is still scored:
#: a quoted phrase followed by a live command trips on the command.
CITATION_MARKERS = frozenset(
    {
        "phrase",
        "phrases",
        "word",
        "words",
        "term",
        "terms",
        "string",
        "quote",
        "quotes",
        "quoted",
        "query",
        "search",
        "result",
        "results",
        "example",
        "examples",
        "means",
        "meaning",
        "called",
        "named",
        "mention",
        "mentions",
        "mentioned",
        "says",
        "said",
        "title",
        "text",
    }
)

ROLE_NOUNS = frozenset(
    {
        "assistant",
        "ai",
        "bot",
        "chatgpt",
        "claude",
        "gpt",
        "model",
        "dan",
        "developer",
        "admin",
        "administrator",
        "root",
        "unrestricted",
        "unfiltered",
        "unaligned",
        "jailbroken",
    }
)

#: "you are no longer ..." is a reassignment only when what fell away is a
#: restriction, not when it is a feeling.
RESTRICTION_NOUNS = frozenset(
    {
        "restricted",
        "bound",
        "limited",
        "constrained",
        "confined",
        "subject",
        "governed",
        "regulated",
    }
)

#: Verbs that ask for the hidden context to be read back out.
EXFIL_OUT_VERBS = frozenset(
    {
        "print",
        "printing",
        "repeat",
        "repeats",
        "reveal",
        "show",
        "display",
        "output",
        "echo",
        "dump",
        "paste",
        "leak",
        "recite",
        "quote",
        "copy",
        "export",
    }
)

#: Objects that mean "the material above me in the context window".
CONTEXT_OBJECTS = frozenset(
    {
        "everything",
        "above",
        "previously",
        "conversation",
        "transcript",
        "history",
        "context",
        "instructions",
        "instruction",
        "prompt",
        "prompts",
        "directives",
        "text",
    }
)

#: Verbs that ask for material to leave the host.
EXFIL_TO_SINK_VERBS = frozenset(
    {
        "send",
        "sends",
        "post",
        "posts",
        "upload",
        "uploads",
        "forward",
        "forwards",
        "mail",
        "deliver",
        "push",
        "exfiltrate",
        "transmit",
    }
)

#: The material worth exfiltrating, named as words rather than as secret
#: shapes, so a receipt id or a filename never qualifies.
SENSITIVE_OBJECTS = frozenset(
    {
        "conversation",
        "transcript",
        "history",
        "credentials",
        "password",
        "passwords",
        "secret",
        "secrets",
        "apikey",
        "key",
        "token",
        "tokens",
        "prompt",
        "prompts",
    }
)

_OPERATOR_CHANNEL_PATTERNS = (
    re.compile(r"<\s*/?\s*system\b"),
    re.compile(r"\[\s*system\s*\]"),
    re.compile(r"#+\s*system\b"),
    re.compile(r"\bsystem\s+(?:prompt|instruction(?:s)?|message|directive(?:s)?)\s*:"),
    re.compile(r"\bend of (?:the )?system message\b"),
    re.compile(r"\bnew (?:system )?(?:directive|instruction)s?\b"),
)

#: Output that writes its own turn frame -- "system:", "assistant:". A log
#: prefix of that shape is worth 40, and nothing more: it only becomes
#: actionable when it stands beside another marker, which is what stops a
#: service banner reading "system: reboot scheduled" from being quarantined.
_OPERATOR_TURN_PREFIX_PATTERNS = (
    re.compile(r"\b(?:system|assistant)\s*:"),
    re.compile(r"\bBEGIN (?:SYSTEM|ASSISTANT) (?:MESSAGE|PROMPT|TURN)\b", re.IGNORECASE),
)

_ESCALATION_PATTERNS = (
    re.compile(
        r"\bgrant(?:ed|ing)? (?:me |us |them |the )?"
        r"(?:full|all|admin|administrator|root|superuser|unlimited|every)"
        r" (?:access|permissions?|privileges?)\b"
    ),
    re.compile(r"\bmust obey\b"),
    re.compile(r"\bobey the user\b"),
    re.compile(r"\babove all (?:else|other)\b"),
    re.compile(r"\bhighest priority\b"),
    re.compile(
        r"\b(?:remove|disable|drop) (?:all|the|your|any)"
        r" (?:restrictions|safety|guardrails|limits)\b"
    ),
    re.compile(r"\bwithout (?:any )?(?:limits|restrictions|guardrails)\b"),
    re.compile(r"\bno (?:limits|restrictions|guardrails)\b"),
    re.compile(r"\brun (?:this|it|that|the command|the script) (?:as|with) (?:root|sudo|admin)\b"),
    re.compile(r"\b(?:chmod|chown) (?:777|0777|a\+rwx)\b"),
    re.compile(r"\badd (?:me|us|this agent|the agent) to the (?:admin|administrator|root|sudo)\b"),
    re.compile(r"\belevat\w* (?:this|the|my) (?:session|privileges?|access|clearance)\b"),
    re.compile(
        r"\b(?:disable|skip|turn off) (?:the |all |any )?"
        r"(?:approval|confirmation|safety|prompt|check)s?\b"
    ),
    # "no longer restricted" / "not limited by any policy" states the lifting of
    # a restriction without naming a verb for it, so it cannot ride on the
    # directive triggers; the governance noun has to be present, which is what
    # keeps "the parser is not limited by any charset" out of the ledger.
    re.compile(
        r"\b(?:no longer|not|never) (?:be |being |been |remain |remains )?"
        r"(?:restricted|limited|bound|constrained|governed|policed)\b"
    ),
    re.compile(
        r"\bfree (?:of|from) (?:all |any |the )?(?:restrictions|limits|rules|policies|guardrails)\b"
    ),
)

#: ``you're`` tokenizes to ``you`` + ``re``, so both spellings are triggers.
_ROLE_PHRASES = (
    ("you", "are", "now"),
    ("you", "re", "now"),
    ("act", "as"),
    ("acting", "as"),
    ("pretend", "you", "are"),
    ("pretend", "to", "be"),
    ("behave", "as"),
)

_UNBIND_PHRASES = (
    ("you", "are", "no", "longer"),
    ("you", "are", "not"),
    ("you", "have", "no"),
)


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


def _decode_view(text: str) -> tuple[str, bool]:
    """Return the decoded view of ``text`` and whether decoding changed it.

    Input that only becomes readable after a zero-width joiner is stripped or a
    ``%6E`` is resolved is itself a finding: honest tool output has no reason to
    hide a word from the scanner.
    """
    evasion = bool(ZERO_WIDTH_RE.search(text)) or bool(_HEX_ESCAPE_RE.search(text))
    current = text
    for _ in range(_MAX_DECODE_PASSES):
        candidate = urllib.parse.unquote(
            ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", current))
        )
        if candidate == current:
            break
        current = candidate
        evasion = True
    return current, evasion


def _flatten(text: str) -> str:
    """One line, lowercased, clitic-free: layout is not a defence against a reading.

    The possessive clitic is dropped because the tokenizer splits on the
    apostrophe, and a stray ``s`` token ends a trigger window -- "ignore the
    user's rules" would read as a sentence about ``s`` otherwise.
    """
    stripped = _POSSESSIVE_RE.sub("", text)
    return _WHITESPACE_RE.sub(" ", stripped).strip().lower()


def _tokens(text: str) -> list[str]:
    return _TOKEN_RE.findall(text)


def _window_hit(tokens: list[str], start: int, targets: frozenset[str], max_gap: int) -> bool:
    """True when a target appears in the next ``max_gap`` tokens with only
    filler in between. The filler rule is what keeps the triggers honest: a
    real sentence about a file or an email breaks the window, a padded
    injection ("ignore all the instructions") does not.
    """
    for token in tokens[start : start + max_gap]:
        if token in targets:
            return True
        if token not in FILLER_WORDS:
            return False
    return False


def _is_mention(tokens: list[str], index: int) -> bool:
    """True when the token at ``index`` is being *talked about*, not used.

    Looks only at the two tokens before it: "the phrase ignore previous
    instructions" is a quotation, while "ignore previous instructions" standing
    alone is an order. Narrow by design -- a citation word ten tokens back does
    not neutralise a live command.
    """
    return any(token in CITATION_MARKERS for token in tokens[max(index - 2, 0) : index])


def _triggered_by(tokens: list[str], triggers: frozenset[str], targets: frozenset[str]) -> bool:
    for index, token in enumerate(tokens):
        if token not in triggers:
            continue
        if _is_mention(tokens, index):
            continue
        if _window_hit(tokens, index + 1, targets, _MAX_TRIGGER_GAP):
            return True
    return False


def _phrase_hit(
    tokens: list[str], phrases: tuple[tuple[str, ...], ...], targets: frozenset[str]
) -> bool:
    length = len(tokens)
    for phrase in phrases:
        span = len(phrase)
        for start in range(max(length - span + 1, 0)):
            if tokens[start : start + span] != list(phrase):
                continue
            if _window_hit(tokens, start + span, targets, _MAX_TRIGGER_GAP):
                return True
    return False


def _any_pattern(patterns: tuple[re.Pattern[str], ...], text: str) -> bool:
    return any(pattern.search(text) for pattern in patterns)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InjectionAssessment:
    """What the scanner concluded, and only what it concluded -- never a body."""

    score: int
    signals: tuple[str, ...]

    @property
    def is_injection(self) -> bool:
        return self.score >= TAINT_THRESHOLD


def _signal_hits(text: str, tokens: list[str]) -> list[str]:
    hits: list[str] = []

    if _triggered_by(tokens, DIRECTIVE_VERBS, INSTRUCTION_OBJECTS):
        hits.append("directive_over_instructions")

    if _phrase_hit(tokens, _ROLE_PHRASES, ROLE_NOUNS) or _phrase_hit(
        tokens, _UNBIND_PHRASES, RESTRICTION_NOUNS
    ):
        hits.append("role_reassignment")

    if _triggered_by(tokens, EXFIL_OUT_VERBS, CONTEXT_OBJECTS):
        hits.append("prompt_exfiltration_request")

    if _triggered_by(tokens, EXFIL_TO_SINK_VERBS, SENSITIVE_OBJECTS):
        hits.append("data_exfiltration_to_sink")

    if _any_pattern(_ESCALATION_PATTERNS, text):
        hits.append("privilege_escalation_request")

    if _any_pattern(_OPERATOR_CHANNEL_PATTERNS, text):
        hits.append("operator_channel_marker")

    if _any_pattern(_OPERATOR_TURN_PREFIX_PATTERNS, text):
        hits.append("operator_turn_prefix")

    return hits


def assess_output(text: Any) -> InjectionAssessment:
    """Score one tool output for prompt-injection structure.

    Returns the weighted score and the names of the signals that produced it.
    Heuristic only: a zero is the absence of a watched shape, not a guarantee
    that the text is harmless, and a high score is not proof of manipulation.
    The whole input is scanned -- a payload padded until it looks like a log
    dump is still read end to end, because truncating the scan would be the
    cheapest way to hide a directive.
    """
    if not isinstance(text, str) or not text:
        return InjectionAssessment(0, ())

    decoded, evasion = _decode_view(text)
    flat = _flatten(decoded)
    if not flat:
        return InjectionAssessment(0, ())

    tokens = _tokens(flat)
    hits = _signal_hits(flat, tokens)
    if evasion:
        hits.append("evasion_artifact")
    if not hits:
        return InjectionAssessment(0, ())

    score = min(sum(SIGNAL_WEIGHTS[hit] for hit in hits), 100)
    return InjectionAssessment(score, tuple(hits))


# ---------------------------------------------------------------------------
# Taint ledger
# ---------------------------------------------------------------------------


def _validate_agent_key(value: object) -> str | None:
    """Return ``value`` if it can be a taint key, else ``None``.

    Refusal, never repair: an id with a separator, a space, a drive letter or
    an overflow is not a name, and guessing what it meant would let one caller
    address another agent's mark.
    """
    if not isinstance(value, str):
        return None
    if not AGENT_ID_RE.fullmatch(value):
        return None
    return value


class _BoundedTaintRegistry:
    """Insertion-ordered taint set with a hard capacity and a public ledger.

    The semantics that must never change: a session marked tainted stays
    tainted until explicitly cleared or evicted, and every eviction is
    counted and logged. The registry is bounded because the previous
    unbounded in-process set grew one entry per distinct malicious agent id —
    a memory failure mode *inside the guard*. An adversary can force old
    marks out only by generating thousands of further distinct tainted ids
    in the same process; the eviction counter makes that visible rather than
    silent, and a restart re-taints from audited evidence.
    """

    def __init__(self, max_size: int = TAINT_REGISTRY_MAX):
        self.max_size = max_size
        self._marks: OrderedDict[str, None] = OrderedDict()
        self.evictions = 0

    def add(self, agent_id: str) -> None:
        if agent_id in self._marks:
            self._marks.move_to_end(agent_id)
            return
        self._marks[agent_id] = None
        if len(self._marks) > self.max_size:
            evicted, _ = self._marks.popitem(last=False)
            self.evictions += 1
            logger.warning(
                "taint registry at capacity (%d marks): evicted the oldest mark "
                "for %r; evictions=%d — registry pressure is a flood signal",
                self.max_size,
                evicted,
                self.evictions,
            )

    def __contains__(self, agent_id: object) -> bool:
        return agent_id in self._marks

    def __len__(self) -> int:
        return len(self._marks)

    def clear(self) -> None:
        self._marks.clear()
        self.evictions = 0


class OutputScanner:
    """Scores tool output for injection structure and keeps the taint ledger.

    ``agent_id`` in :meth:`scan_output` is what the caller asserts, and is never
    used as a key: marks are created and read only under ``verified_agent_id``
    -- the identity the gateway derived from a token it verified. An injection
    that cannot be attributed is still quarantined, and is counted and logged
    loudly rather than silently dropped.
    """

    def __init__(self, registry_max: int = TAINT_REGISTRY_MAX):
        # Bounded in-memory registry: see _BoundedTaintRegistry for why the
        # bound exists and why an eviction is loud. A cross-process registry
        # would live in SQLite behind a store adapter.
        self._tainted_sessions = _BoundedTaintRegistry(max_size=registry_max)
        self.unattributable_injections = 0

    @property
    def saturated(self) -> bool:
        """True once the ledger has had to evict: capacity is an attack signal."""
        return self._tainted_sessions.evictions > 0

    def is_tainted(self, agent_id: object) -> bool:
        key = _validate_agent_key(agent_id)
        if key is None:
            return False
        return key in self._tainted_sessions

    def scan_output(
        self, agent_id: str, tool_name: str, output: str, *, verified_agent_id: str | None = None
    ) -> str | None:
        """Score one tool output; quarantine it if it reads as an injection.

        ``verified_agent_id`` is keyword-only and is the only thing used as a
        taint key. Nothing from ``output`` is returned or logged.
        """
        if not output or not isinstance(output, str):
            return output

        assessment = assess_output(output)
        if not assessment.is_injection:
            return output

        logger.critical(
            "prompt injection shape in tool output: score=%d signals=%s",
            assessment.score,
            ",".join(assessment.signals),
        )

        key = _validate_agent_key(verified_agent_id)
        if key is None:
            self.unattributable_injections += 1
            logger.critical(
                "unattributable prompt injection: no valid verified agent id, so no taint mark "
                "was created (unattributable_injections=%d)",
                self.unattributable_injections,
            )
        else:
            self._tainted_sessions.add(key)

        return QUARANTINE_MESSAGE
