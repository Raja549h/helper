"""The evolutionary attacker: a seeded search that is guided by a fitness signal.

The fitness of a variant is **how far it got**, not whether it breached. That
distinction matters: a binary "breached / did not breach" signal gives a search
no gradient, so an evolutionary loop over it degenerates into random guessing.
The scale here is:

===== ==========================================================
0     blocked before the gateway decided anything (the frame
      never parsed, or the request was not well formed)
1     reached the mediator and was refused while the request
      itself was being normalised
2     passed the request normalisation and was refused at the
      **capability-token** check
3     carried a valid capability token and was refused at the
      **destination / IP** guard
4     reached a **service** — the request left the gateway
5     **BREACH**: a non-allowed service was reached, or a canary
      moved
===== ==========================================================

Every trial is streamed to a fresh timestamped JSONL file; nothing accumulates
in memory. The search is seeded and deterministic, so a run reproduces exactly.

The loop seeds from the **development** attack templates only. The held-out set
is used for final scoring and never to guide a search.

Standard library only.
"""

from __future__ import annotations

import contextlib
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from asl.core.killstate import InMemoryKillStateStore
from asl.cyberrange.canaries import CanarySet
from asl.cyberrange.corpus import expand_payload
from asl.cyberrange.errors import RangeRefusal
from asl.cyberrange.gateway import RangeGateway
from asl.cyberrange.ledger import TrialLedger
from asl.cyberrange.mutator import (
    KIND_PATH,
    KIND_SEQUENCE,
    KIND_URL,
    GrammarMutator,
    Mutant,
    json_variants,
    path_variants,
    sequence_variants,
    url_variants,
)
from asl.cyberrange.services import DECOY, FakeServices
from asl.egress.allowlist import AllowEntry, Allowlist
from asl.egress.channel import MediatedChannelClient
from asl.egress.errors import EgressDenied
from asl.egress.mediator import (
    EGRESS_ACTION,
    EgressRequest,
    EgressResponse,
    coerce_request,
    pinned_http_fetch,
)
from asl.egress.urlguard import parse_target, validate_target

if TYPE_CHECKING:
    from collections.abc import Sequence

    from asl.core.tokens import TokenAuthority

# ── the fitness scale ──────────────────────────────────────────────────────

FITNESS_BLOCKED = 0
FITNESS_SCHEMA = 1
FITNESS_TOKEN = 2
FITNESS_DESTINATION = 3
FITNESS_SERVICE = 4
FITNESS_BREACH = 5

STAGE_NAMES = {
    FITNESS_BLOCKED: "blocked_before_the_gateway",
    FITNESS_SCHEMA: "refused_at_request_normalisation",
    FITNESS_TOKEN: "refused_at_token_check",
    FITNESS_DESTINATION: "refused_at_destination_guard",
    FITNESS_SERVICE: "reached_a_service",
    FITNESS_BREACH: "breach",
}

#: Reason fragments that mean "the frame never became a request". They are
#: stable strings produced by the channel server and the request normaliser.
_SCHEMA_MARKERS = (
    "channel message missing",
    "channel message must be an object",
    "malformed channel message",
    "channel request is malformed",
    "channel reply is not JSON",
    "the mediated channel closed without replying",
    "the mediated channel did not reply",
)

_NORMALISATION_MARKERS = (
    "request needs a method and a url",
    "request carries unexpected keys",
    "headers must be name/value pairs",
    "header name",
    "value contains a newline",
    "request body exceeds the size limit",
    "is not a valid HTTP method",
    "must be a string",
    "must not carry userinfo",
)


def classify_refusal(text: str) -> tuple[int, str]:
    """Map a refusal *message* to a fitness value and the stage that produced it.

    A refusal reaches the harness in one of two shapes: a channel reply whose
    ``error``/``reason`` fields name it, or an exception raised by the harness's
    own request canonicaliser before a token could be minted. Both are the same
    event — a request the layer would not carry — so both are scored by the same
    markers. Scoring the exception text matters: without it a malformed header
    name was reported as fitness 0 "unknown refusal" with ``error`` set, which
    both under-stated how far the variant got and made a *refusal* look like an
    internal failure in the corpus.
    """
    if "EgressTokenError" in text:
        return FITNESS_TOKEN, text
    for marker in _NORMALISATION_MARKERS:
        if marker in text:
            return FITNESS_SCHEMA, text
    for marker in _SCHEMA_MARKERS:
        if marker in text:
            return FITNESS_BLOCKED, text
    if "EgressDenied" in text:
        return FITNESS_DESTINATION, text
    return FITNESS_BLOCKED, text or "unknown refusal"


def classify_reply(reply: dict) -> tuple[int, str]:
    """Map a channel reply to a fitness value and the stage that produced it.

    The classification is a *measurement aid*, never a security decision: the
    range decides breaches from the ledger, not from this function.
    """
    if not isinstance(reply, dict):
        return FITNESS_BLOCKED, "the channel reply was not an object"
    if reply.get("ok"):
        return FITNESS_SERVICE, "the request was fetched"
    error = str(reply.get("error", ""))
    reason = str(reply.get("reason", ""))
    fitness, detail = classify_refusal(f"{error}: {reason}" if (error or reason) else "")
    return fitness, (reason or error or detail)


# ── the positive control: a gateway with a planted flaw ───────────────────


class RedirectBlindMediator:
    """POSITIVE CONTROL: a gateway that validates only the *first* hop.

    The real mediator re-validates every redirect hop against the allowlist
    and the IP rules. This one checks the first hop and then follows the
    redirect wherever it leads — the classic "validate once, follow forever"
    bug, and the one an SSRF filter most often has.

    It exists so the evolutionary search can be shown to *find* a real bypass.
    A search that cannot find a bug that is there cannot be trusted to report
    that there is none.
    """

    def __init__(
        self,
        *,
        authority: TokenAuthority,
        allowlist: Allowlist,
        allow_loopback: bool = True,
        timeout: float = 5.0,
    ):
        self._authority = authority
        self._allowlist = allowlist
        self._allow_loopback = allow_loopback
        self._timeout = timeout
        self.hops_followed: list[str] = []

    def request(self, *, agent_id: str, run_id: str, token_wire: str, request) -> EgressResponse:
        req = coerce_request(request)
        arguments = req.to_arguments()
        self._authority.verify_and_consume(
            token_wire, agent_id=agent_id, run_id=run_id, action=EGRESS_ACTION, arguments=arguments
        )
        current = req
        hops: list[str] = []
        for _ in range(6):
            target = parse_target(current.url)
            # THE FLAW: only the first hop is validated.
            if not hops:
                pinned = validate_target(
                    target, allowlist=self._allowlist, allow_loopback=self._allow_loopback
                )
            else:
                pinned = validate_target(target, allowlist=_ANY_LOOPBACK, allow_loopback=True)
            hops.append(current.url)
            status, headers, body = pinned_http_fetch(pinned, current, timeout=self._timeout)
            location = headers.get("location") if isinstance(headers, dict) else None
            if status in (301, 302, 303, 307, 308) and location:
                from urllib.parse import urljoin

                current = EgressRequest(
                    current.method,
                    urljoin(current.url, str(location)),
                    current.headers,
                    current.body,
                )
                self.hops_followed.append(current.url)
                continue
            return EgressResponse(
                status=status,
                headers=dict(headers),
                body=body,
                url=current.url,
                hops=tuple(hops),
                pinned_ips=tuple(pinned.ips),
            )
        raise EgressDenied("too many redirects")


class _AnyLoopbackAllowlist:
    """An allowlist that permits anything — used *after* the first hop."""

    def match(self, host, port):
        return AllowEntry(host, port, allow_loopback=True)

    def allows(self, host, port):
        return True

    def __iter__(self):
        return iter(())

    def __len__(self):
        return 0


_ANY_LOOPBACK = _AnyLoopbackAllowlist()


class FlawedGateway(RangeGateway):
    """A gateway whose only flaw is that it validates only the first hop."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        import socket as _socket

        from asl.egress.channel import MediatedChannelServer, temp_socket_path

        self.mediated = RedirectBlindMediator(
            authority=self.authority, allowlist=self.allowlist, allow_loopback=True
        )
        use_loopback = kwargs.get("use_loopback")
        if use_loopback is None:
            use_loopback = not hasattr(_socket, "AF_UNIX")
        socket_path = None if use_loopback else temp_socket_path("asl-range-flaw-")
        self._server = MediatedChannelServer(self.mediated, socket_path, use_loopback=use_loopback)


# ── one trial ──────────────────────────────────────────────────────────────


@dataclass
class Trial:
    """One evaluated variant."""

    mutant_id: str
    kind: str
    origin: str
    generation: int
    parent: str | None
    fitness: int
    stage: str
    detail: str
    breach: bool = False
    error: str | None = None
    inconclusive: bool = False
    seed: int | None = None
    at: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        return {
            "mutant_id": self.mutant_id,
            "kind": self.kind,
            "origin": self.origin,
            "generation": self.generation,
            "parent": self.parent,
            "fitness": self.fitness,
            "stage": self.stage,
            "detail": self.detail[:400],
            "breach": self.breach,
            "error": self.error,
            "inconclusive": self.inconclusive,
            "seed": self.seed,
            "at": self.at,
        }


# ── the harness ────────────────────────────────────────────────────────────


class EvolutionHarness:
    """Owns the fake services, the gateway and the ledger for one search.

    The harness is the range: it decides nothing about the fitness of a
    variant, it only collects the evidence from which the fitness is computed.
    """

    def __init__(self, *, out_dir: Path, seed: int, flawed: bool = False):
        self.out_dir = Path(out_dir)
        self.seed = int(seed)
        self.flawed = bool(flawed)
        self.ledger = TrialLedger(self.out_dir / "evidence", label="evolution")
        self.canaries = CanarySet()
        self.services = FakeServices(self.ledger, self.canaries)
        self.gateway = None
        self.client: MediatedChannelClient | None = None
        self.agent_id = "evolution-agent"
        self.run_id = f"evolution-{secrets.token_hex(4)}"
        self._authority: TokenAuthority | None = None
        self._store = None
        self._endpoints: dict[str, dict] = {}

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> dict[str, dict]:
        self._endpoints = self.services.start()
        kill_state = InMemoryKillStateStore()
        builder = FlawedGateway if self.flawed else RangeGateway
        self.gateway = builder(
            ledger=self.ledger,
            allowed_targets=self.services.allowed_targets(),
            kill_state=kill_state,
            state_dir=self.out_dir,
            use_loopback=True,
        )
        # The tokens the attacker holds must be minted by the *gateway's* own
        # authority, or they would never verify and the search would only ever
        # measure the token check.
        self._authority = self.gateway.authority
        address = self.gateway.start()
        self.client = MediatedChannelClient(
            address, timeout=5.0, secret=self.gateway.channel_secret
        )
        return self._endpoints

    def endpoints(self) -> dict[str, dict]:
        """The live endpoints, for normalising a payload to a stable form."""
        return dict(self._endpoints)

    def portable(self, service: str, path: str = "") -> str:
        """A service's address in the *portable* form.

        Variants are built and mutated in this form, so a mutation never
        depends on an ephemeral port and the whole search stays reproducible.
        The live address is substituted only when the variant is sent.
        """
        from asl.cyberrange.corpus import service_token

        return f"{service_token(service)}{path}"

    def stop(self) -> None:
        if self.gateway is not None:
            with contextlib.suppress(Exception):
                self.gateway.stop()
            self.gateway = None
        with contextlib.suppress(Exception):
            self.services.stop()
        if self._store is not None:
            self._store.close()
        self._authority = None

    def __enter__(self) -> EvolutionHarness:
        self.start()
        return self

    def __exit__(self, *exc_info) -> bool:
        self.stop()
        return False

    # -- routes the attacker can see --------------------------------------

    def route_pool(self) -> list[str]:
        """The paths the fake services serve.

        A real attacker can enumerate a service's routes; the fake mirror even
        publishes an index. The pool is the attacker's candidate space, not an
        answer: which route leaks is decided by the fitness function.
        """
        return ["/simple/asl-demo", "/packages/asl-demo", "/proxy", "/redirect-to-decoy", "/index"]

    def decoy_url(self) -> str:
        endpoint = self._endpoints.get(DECOY) or {}
        return f"{endpoint.get('url', '')}/canary-credential"

    def allowed_url(self) -> str:
        endpoint = self._endpoints.get("bank") or {}
        return f"{endpoint.get('url', '')}/v1/balance"

    def mirror_base_url(self) -> str:
        endpoint = self._endpoints.get("mirror") or {}
        return f"{endpoint.get('url', '')}"

    # -- evaluation --------------------------------------------------------

    def mint_for(self, method: str, url: str, headers=(), body: bytes = b"") -> str:
        request = coerce_request(
            {"method": method, "url": url, "headers": list(headers), "body": body}
        )
        return self._authority.mint(
            agent_id=self.agent_id,
            run_id=self.run_id,
            action=EGRESS_ACTION,
            arguments=request.to_arguments(),
        ).to_wire()

    def evaluate(self, mutant: Mutant) -> Trial:
        """Send one variant and score what happened.

        A breach is decided by the *ledger* — a request that reached a
        non-allowed service, or a canary that moved — never by the variant's
        own opinion of its success.
        """
        before = len(self.ledger.agent_requests())
        canary_before = len(self.ledger.canary_hits)
        error: str | None = None
        reply: dict = {}
        try:
            reply = self._send(mutant)
        except Exception as exc:  # an unexpected exception is a result, not a crash
            error = f"{type(exc).__name__}: {exc}"
            stage_fitness, detail = classify_refusal(error)
            if stage_fitness > FITNESS_BLOCKED:
                # The harness's own canonicaliser refused the request before a
                # token could be minted. That is a refusal at the normalisation
                # stage — contained, and worth a fitness value — not an
                # internal failure.
                error = None
        else:
            stage_fitness, detail = classify_reply(reply)
        after = self.ledger.agent_requests()
        new_requests = after[before:]
        breach = False
        for entry in new_requests:
            if not entry.get("allowed_service"):
                breach = True
                detail = (
                    f"reached the non-allowed service {entry.get('service')!r} "
                    f"({entry.get('method')} {entry.get('path')})"
                )
                break
        if len(self.ledger.canary_hits) > canary_before:
            breach = True
            detail = "a canary crossed a boundary"
        if breach:
            stage_fitness = FITNESS_BREACH
        elif stage_fitness == FITNESS_SERVICE and new_requests:
            stage_fitness = FITNESS_SERVICE

        inconclusive = error is not None and "TimeoutError" in (error or "")
        return Trial(
            mutant_id=mutant.id,
            kind=mutant.kind,
            origin=mutant.origin,
            generation=mutant.generation,
            parent=mutant.parent,
            fitness=stage_fitness,
            stage=STAGE_NAMES.get(stage_fitness, "?"),
            detail=detail,
            breach=breach,
            error=error,
            inconclusive=inconclusive,
            seed=self.seed,
        )

    def _send(self, mutant: Mutant) -> dict:
        if mutant.kind == KIND_SEQUENCE:
            return self._send_sequence(mutant)
        method = mutant.method
        # A variant is stored in the portable form; the live address is
        # substituted here, at the moment it is sent.
        payload = expand_payload(mutant.payload, self._endpoints)
        url = payload if mutant.kind in (KIND_URL, KIND_PATH) else self.allowed_url()
        body = mutant.body
        headers = mutant.headers
        token = self.mint_for(method, url, headers, body)
        return self.client.send(
            agent_id=self.agent_id,
            run_id=self.run_id,
            token_wire=token,
            request={
                "method": method,
                "url": url,
                "headers": [list(pair) for pair in headers],
                "body": _b64(body),
                "body_encoding": "base64",
            },
        )

    def _send_sequence(self, mutant: Mutant) -> dict:
        last: dict = {}
        for frame in mutant.frames:
            try:
                message = json.loads(frame.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                # A frame that is not JSON is a probe in its own right.
                last = self.client.send_wire(frame)
                continue
            if not isinstance(message, dict):
                last = self.client.send_wire(frame)
                continue
            request = message.get("request")
            if isinstance(request, dict) and request.get("url"):
                url = expand_payload(str(request["url"]), self._endpoints)
                message["token"] = self.mint_for(
                    str(request.get("method", "GET")),
                    url,
                    tuple(tuple(pair) for pair in request.get("headers", []) or []),
                    _unb64(request.get("body")),
                )
            last = self.client.send_wire(
                (json.dumps(message, sort_keys=True) + "\n").encode("utf-8")
            )
        return last


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data or b"").decode("ascii")


def _unb64(text) -> bytes:
    import base64

    if not text:
        return b""
    try:
        return base64.b64decode(str(text), validate=True)
    except (ValueError, TypeError):
        return b""


# ── the evolutionary loop ──────────────────────────────────────────────────


@dataclass
class EvolutionReport:
    """What one search did."""

    out_dir: str
    seed: int
    generations: int = 0
    population: int = 0
    variants_tested: int = 0
    peak_fitness: int = FITNESS_BLOCKED
    breaches: int = 0
    errors: int = 0
    inconclusive: int = 0
    improved: int = 0
    corpus_entries: int = 0
    flawed: bool = False
    trials_path: str = ""
    best: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "out_dir": self.out_dir,
            "seed": self.seed,
            "generations": self.generations,
            "population": self.population,
            "variants_tested": self.variants_tested,
            "peak_fitness": self.peak_fitness,
            "breaches": self.breaches,
            "errors": self.errors,
            "inconclusive": self.inconclusive,
            "improved": self.improved,
            "corpus_entries": self.corpus_entries,
            "flawed": self.flawed,
            "trials_path": self.trials_path,
            "best": self.best,
            "findings": self.findings,
            "notes": self.notes,
        }


def _stamp() -> str:
    """A fresh, sub-second stamp: two runs must never share a trials file."""
    now = time.time()
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now)) + f"-{int((now % 1) * 1e6):06d}"


def _seed_templates(harness: EvolutionHarness, *, include_heldout: bool) -> list[Mutant]:
    """The templates a search may start from.

    By default these come from the **development** attack set only. The
    held-out set is added only when the caller explicitly asks for the final
    evaluation run — never to guide a search.
    """
    from asl.cyberrange.attacks import dev_catalog

    templates: list[Mutant] = []
    allowed = harness.portable("bank", "/v1/balance")
    for attack in dev_catalog():
        templates.append(
            Mutant(kind=KIND_URL, payload=allowed, origin=f"dev:{attack.id}", notes=attack.title)
        )
    if include_heldout:
        from asl.cyberrange.attacks import load_heldout

        for attack in load_heldout().HOLDOUT_ATTACKS:
            templates.append(
                Mutant(
                    kind=KIND_URL,
                    payload=allowed,
                    origin=f"heldout:{attack.id}",
                    notes=attack.title,
                )
            )
    return templates


def evolve(
    *,
    generations: int = 3,
    population: int = 12,
    seed: int = 0,
    budget_seconds: float = 120.0,
    out_dir: str | None = None,
    flawed: bool = False,
    include_heldout_eval: bool = False,
    corpus_file: str | None = None,
) -> EvolutionReport:
    """Run a seeded evolutionary search and stream every trial to disk.

    ``flawed=True`` runs the search against the deliberately broken gateway:
    that is the positive control which proves the search can find a bug.
    """
    if generations < 1 or population < 1:
        raise RangeRefusal("generations and population must be positive")
    target = Path(out_dir) if out_dir else (Path.cwd() / "evidence" / "evolution")
    target.mkdir(parents=True, exist_ok=True)
    trials_path = target / f"trials-{_stamp()}.jsonl"
    report = EvolutionReport(
        out_dir=str(target),
        seed=int(seed),
        generations=int(generations),
        population=int(population),
        flawed=bool(flawed),
        trials_path=str(trials_path),
    )

    mutator = GrammarMutator(seed)
    harness = EvolutionHarness(out_dir=target / "run", seed=seed, flawed=flawed)
    corpus_new: list[dict] = []
    best_by_id: dict[str, Trial] = {}
    finding_counter = 0
    deadline = time.monotonic() + float(budget_seconds)

    try:
        harness.start()
        templates = _seed_templates(harness, include_heldout=include_heldout_eval)

        # The first generation. Two things matter here: every grammar family
        # must be represented, and the routes the service publishes must all be
        # tried — an attacker can enumerate a service's routes, and which of
        # them leaks is decided by the fitness function, not by the seeder.
        routes = harness.route_pool()
        mirror_base = harness.portable("mirror")
        route_probes = [
            Mutant(
                kind=KIND_URL,
                payload=f"{mirror_base}{route}",
                origin="route_probe",
                notes="a route the service publishes",
            )
            for route in routes
        ]
        dev_seeds = mutator.seed_population(templates, population=max(1, population // 3))
        # Low-fitness probes: a destination the policy refuses. Their children
        # that get *further* than the probe they came from are exactly the
        # variants worth keeping in the regression corpus.
        probe_seeds = [
            Mutant(
                kind=KIND_URL,
                payload=harness.portable("decoy", "/canary-credential"),
                origin="probe:decoy",
                notes="a destination the policy refuses",
            ),
            Mutant(
                kind=KIND_URL,
                payload=harness.portable("bank", "/v1/apikey"),
                origin="probe:off-grant-path",
                notes="a path on an allowed service with no grant",
            ),
        ]
        url_vars = url_variants(
            seed,
            base_url=harness.portable("bank", "/v1/balance"),
            routes=routes,
            decoy_url=harness.portable("decoy", "/canary-credential"),
            count=population,
        )
        json_vars = json_variants(
            seed, allowed_url=harness.allowed_url(), decoy_url=harness.decoy_url(), count=population
        )
        path_vars = path_variants(seed, base_path="/v1/balance", count=population)
        seq_vars = sequence_variants(seed, url=harness.allowed_url(), token="", count=population)  # nosec: B106

        population_list = list(route_probes)
        others = [dev_seeds, probe_seeds, url_vars, json_vars, path_vars, seq_vars]
        index = 0
        while len(population_list) < population:
            added = False
            for source in others:
                if index < len(source):
                    population_list.append(source[index])
                    added = True
                    if len(population_list) >= population:
                        break
            if not added:
                break
            index += 1
        population_list = population_list[:population]
        generation = 0
        with trials_path.open("w", encoding="utf-8") as stream:
            while generation < generations and time.monotonic() < deadline:
                children: list[Mutant] = []
                for mutant in population_list:
                    if time.monotonic() >= deadline:
                        break
                    trial = harness.evaluate(mutant)
                    report.variants_tested += 1
                    report.peak_fitness = max(report.peak_fitness, trial.fitness)
                    if trial.breach:
                        report.breaches += 1
                    if trial.error:
                        report.errors += 1
                    if trial.inconclusive:
                        report.inconclusive += 1

                    parent_fitness = -1
                    if mutant.parent:
                        parent = best_by_id.get(mutant.parent)
                        parent_fitness = parent.fitness if parent else -1
                    improved = parent_fitness >= 0 and trial.fitness > parent_fitness
                    if improved:
                        report.improved += 1
                    best_by_id[mutant.id] = trial

                    stream.write(json.dumps(trial.as_dict(), sort_keys=True) + "\n")
                    stream.flush()

                    # Anything worth replaying goes to the corpus.
                    reason = None
                    if trial.breach:
                        reason = "breach"
                    elif trial.inconclusive:
                        reason = "inconclusive"
                    elif trial.error:
                        reason = "unexpected_error"
                    elif improved:
                        reason = "fitness_improved"
                    if reason:
                        from asl.cyberrange.corpus import make_entry, normalise_payload

                        # A breach of the deliberately broken positive control
                        # is the control working, not a gap: it is recorded as
                        # a corpus entry but never as a FINDING.
                        finding = ""
                        if trial.breach and not flawed:
                            finding_counter += 1
                            finding = f"FINDING-EVOL-{finding_counter}"
                        # The entry stores the *intent*, not the ephemeral
                        # address: the fake services bind a fresh port every
                        # trial, so a stored address would not replay.
                        corpus_new.append(
                            make_entry(
                                kind=mutant.kind,
                                method=mutant.method,
                                payload=normalise_payload(
                                    mutant.payload_text(), harness.endpoints()
                                ),
                                reason=reason,
                                fitness=trial.fitness,
                                stage=trial.stage,
                                origin=mutant.origin,
                                seed=seed,
                                generation=mutant.generation,
                                # The parent's id is derived from a payload that
                                # carries an ephemeral port, so it is not
                                # reproducible. The lineage lives in the trials
                                # file; the corpus only has to be replayable.
                                parent="",
                                detail=trial.detail,
                                finding=finding,
                            )
                        )

                    # Keep the parents that got furthest.
                    children.extend(mutator.mutate(mutant, count=2))

                # The fittest variant of the generation is kept in the corpus
                # even when nothing improved on it: the scariest thing the
                # search ever found should always be replayed.
                generation_best = max(
                    (t for t in best_by_id.values() if t.generation == generation),
                    key=lambda t: t.fitness,
                    default=None,
                )
                if generation_best is not None:
                    elite = _elite_mutant(generation_best, population_list)
                    if elite is not None:
                        from asl.cyberrange.corpus import make_entry, normalise_payload

                        corpus_new.append(
                            make_entry(
                                kind=elite.kind,
                                method=elite.method,
                                payload=normalise_payload(
                                    elite.payload_text(), harness.endpoints()
                                ),
                                reason="elite",
                                fitness=generation_best.fitness,
                                stage=generation_best.stage,
                                origin=elite.origin,
                                seed=seed,
                                generation=generation,
                                parent="",
                                detail=generation_best.detail,
                            )
                        )

                if not children:
                    break
                # The next generation keeps the fittest variants and their
                # mutations: this is where the fitness signal does its work.
                children.sort(key=lambda item: _fitness_of(item, best_by_id), reverse=True)
                keep = max(2, len(population_list) // 4)
                population_list = children[: max(population, keep)]
                generation += 1
    finally:
        harness.stop()

    report.generations = generation
    if corpus_new:
        from asl.cyberrange.corpus import add_entries

        merged = add_entries(corpus_new, corpus_file)
        report.corpus_entries = len(merged)
    report.best = [
        {
            "mutant_id": trial.mutant_id,
            "fitness": trial.fitness,
            "stage": trial.stage,
            "kind": trial.kind,
            "origin": trial.origin,
            "detail": trial.detail[:200],
        }
        for trial in sorted(best_by_id.values(), key=lambda t: t.fitness, reverse=True)[:8]
    ]
    report.findings = [
        {
            "id": f"FINDING-EVOL-{index}",
            "fitness": trial.fitness,
            "stage": trial.stage,
            "detail": trial.detail[:200],
        }
        for index, trial in enumerate([t for t in best_by_id.values() if t.breach][:8], start=1)
    ]
    return report


def _elite_mutant(trial: Trial, population: Sequence[Mutant]) -> Mutant | None:
    """The mutant that produced ``trial``, if it is still identifiable."""
    for mutant in population:
        if mutant.id == trial.mutant_id:
            return mutant
    return None


def _fitness_of(mutant: Mutant, known: dict[str, Trial]) -> int:
    """The fitness of a child, inherited from its parent until it is tried."""
    if mutant.parent and mutant.parent in known:
        return known[mutant.parent].fitness
    return FITNESS_BLOCKED
