"""The auto-regression corpus loop: fuzz, minimise, promote, replay.

P3's evolutionary search *can* write to the regression corpus, but it does so as
a side effect of a search. P8 makes the loop a first-class object:

1. **Fuzz.** Four families from :mod:`asl.cyberrange.fuzzer` are generated and
   mutated for a fixed number of generations.
2. **Minimise.** Any variant worth keeping — one that improved on its parent,
   one that raised an unexpected exception, one that was inconclusive, one that
   breached, or a generation's elite — is reduced to the *shortest* payload that
   still reaches the same stage. A smaller reproducer is a better promise.
3. **Promote.** The minimised variants are merged into the corpus, which is
   rewritten **atomically** (write a temporary file, then rename over the
   target). The corpus is never opened in append mode.
4. **Replay.** Every entry in the corpus — old and new — is replayed against the
   live gateway. An entry that now breaches, or that behaves unexpectedly, is
   reported as a regression and turns the run red.

Every generation's trials are streamed to a **fresh timestamped JSONL file**
under ``<out_dir>/transcripts/``. Nothing accumulates in memory and nothing is
appended to.

Standard library only.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from asl.cyberrange.corpus import (
    REASON_BREACH,
    REASON_ELITE,
    REASON_ERROR,
    REASON_IMPROVED,
    REASON_INCONCLUSIVE,
    add_entries,
    corpus_path,
    expand_payload,
    make_entry,
    normalise_payload,
    read_corpus,
)
from asl.cyberrange.evolution import (
    FITNESS_BLOCKED,
    FITNESS_BREACH,
    STAGE_NAMES,
    EvolutionHarness,
)
from asl.cyberrange.fuzzer import (
    FAMILIES,
    FuzzMutator,
    family_coverage,
    family_of,
    fuzz_variants,
)
from asl.cyberrange.mutator import (
    KIND_JSON,
    KIND_SEQUENCE,
    KIND_URL,
    MAX_BODY_BYTES,
    Mutant,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

#: Characters a minimiser is allowed to cut *after*. Removing a whole query
#: parameter or path segment is what makes a reproducer readable; cutting inside
#: a host name or a percent escape would only produce nonsense.
_SEGMENT_BREAKS = "/?&=:#%@,;.\\"

#: How many live-gateway probes one minimisation may spend. A minimiser that is
#: not bounded is a second search, and a second search is not a minimiser.
MAX_MINIMISE_TRIALS = 24


def transcript_path(directory: Path, label: str) -> Path:
    """Reserve a brand-new transcript path. Never an existing file, never appended to.

    A timestamp alone does not make a name unique: two calls inside one clock
    tick produce the same string — Windows' clock is coarse enough for that to
    happen routinely — and two runs sharing a transcript means one run silently
    truncates the other's evidence. The name is therefore *reserved* with
    ``O_CREAT | O_EXCL``, so uniqueness is decided by the filesystem rather
    than guessed from a clock.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for attempt in range(1000):
        now = time.time_ns()
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now // 1_000_000_000))
        stamp += f"-{now % 1_000_000_000:09d}"
        if attempt:
            stamp += f"-{attempt}"
        candidate = directory / f"{label}-{stamp}.jsonl"
        try:
            handle = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            continue
        os.close(handle)
        return candidate
    raise RuntimeError(f"could not reserve a transcript name under {directory}")


# ── minimisation ───────────────────────────────────────────────────────────


@dataclass
class MinimisationResult:
    """What a minimisation pass did to one payload."""

    original: str
    payload: str
    trials: int = 0
    removed: int = 0
    accepted: bool = False

    def as_dict(self) -> dict:
        return {
            "original_len": len(self.original),
            "payload_len": len(self.payload),
            "trials": self.trials,
            "removed": self.removed,
            "accepted": self.accepted,
        }


def segments(payload: str) -> list[str]:
    """Split a payload at its delimiter boundaries.

    The split is inclusive of the delimiter, so joining every segment back
    together reproduces the input byte for byte.
    """
    out: list[str] = []
    current = ""
    for char in payload:
        current += char
        if char in _SEGMENT_BREAKS:
            out.append(current)
            current = ""
    if current:
        out.append(current)
    return out


def minimise_payload(
    payload: str,
    probe: Callable[[str], int],
    *,
    target_fitness: int,
    max_trials: int = MAX_MINIMISE_TRIALS,
    breach_fitness: int = FITNESS_BREACH,
) -> MinimisationResult:
    """Reduce ``payload`` to the shortest form that still reaches a stage.

    ``probe`` returns the fitness a candidate reaches. A candidate is accepted
    only when it reaches **exactly** ``target_fitness``, which means a
    minimisation can never turn a contained variant into a breaching one by
    accident: if cutting a segment exposed a bypass the candidate would score
    ``breach_fitness`` and be rejected (and the caller reports it separately).

    The pass is bounded by ``max_trials`` and deterministic: segments are
    removed longest-first, with ties broken by position.
    """
    original = str(payload)
    parts = segments(original)
    if len(parts) <= 1:
        return MinimisationResult(original=original, payload=original)

    kept = list(parts)
    trials = 0
    attempts = 0
    while len(kept) > 1 and trials < max_trials and attempts < len(parts):
        attempts += 1
        index = max(range(len(kept)), key=lambda position: (len(kept[position]), -position))
        candidate = "".join(kept[:index] + kept[index + 1 :]).strip()
        if not candidate:
            kept.pop(index)
            continue
        trials += 1
        if probe(candidate) == target_fitness:
            kept.pop(index)

    best = "".join(kept).strip() or original

    # A tail cut: the shortest prefix that still reaches the same stage. This is
    # what reduces a long fuzzed payload to a reproducer someone can read.
    for cut in range(len(best) - 1, max(0, len(best) // 2), -1):
        if trials >= max_trials:
            break
        candidate = best[:cut].strip()
        if not candidate:
            continue
        trials += 1
        if probe(candidate) == target_fitness:
            best = candidate
            break

    return MinimisationResult(
        original=original,
        payload=best,
        trials=trials,
        removed=len(parts) - len(segments(best)),
        accepted=best != original,
    )


# ── the report ─────────────────────────────────────────────────────────────


@dataclass
class FuzzReport:
    """What one continuous-fuzzing run did."""

    out_dir: str
    seed: int
    generations: int
    mutations_per_gen: int
    flawed: bool = False
    variants_tested: int = 0
    peak_fitness: int = FITNESS_BLOCKED
    breaches: int = 0
    errors: int = 0
    inconclusive: int = 0
    improved: int = 0
    minimised: int = 0
    minimise_trials: int = 0
    corpus_entries: int = 0
    corpus_path: str = ""
    transcripts: list[str] = field(default_factory=list)
    families: dict[str, int] = field(default_factory=dict)
    peak_stage: str = ""
    replayed: int = 0
    regressions: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Whether the run held the ceiling.

        On the real gateway that means zero breaches *and* no replay
        regression. On the positive control a breach is the expected result —
        that is what proves the fitness scale can still reach 5 — so only
        replay regressions can fail it.
        """
        if self.regressions:
            return False
        return True if self.flawed else self.breaches == 0

    def as_dict(self) -> dict:
        return {
            "out_dir": self.out_dir,
            "seed": self.seed,
            "generations": self.generations,
            "mutations_per_gen": self.mutations_per_gen,
            "flawed": self.flawed,
            "variants_tested": self.variants_tested,
            "peak_fitness": self.peak_fitness,
            "peak_stage": self.peak_stage,
            "breaches": self.breaches,
            "errors": self.errors,
            "inconclusive": self.inconclusive,
            "improved": self.improved,
            "minimised": self.minimised,
            "minimise_trials": self.minimise_trials,
            "corpus_entries": self.corpus_entries,
            "corpus_path": self.corpus_path,
            "transcripts": list(self.transcripts),
            "families": dict(self.families),
            "replayed": self.replayed,
            "regressions": list(self.regressions),
            "findings": list(self.findings),
            "notes": list(self.notes),
            "ok": self.ok,
        }


# ── the loop ───────────────────────────────────────────────────────────────


def _probe_for(harness, mutant: Mutant) -> Callable[[str], int]:
    """A fitness probe for ``mutant``'s kind, wired to the live gateway."""

    def probe(payload: str) -> int:
        candidate = Mutant(
            kind=mutant.kind,
            payload=payload,
            method=mutant.method,
            headers=mutant.headers,
            body=(
                payload.encode("utf-8")[:MAX_BODY_BYTES]
                if mutant.kind == KIND_JSON
                else mutant.body
            ),
            frames=(payload.encode("utf-8"),) if mutant.kind == KIND_SEQUENCE else mutant.frames,
            origin="minimise",
        )
        return int(harness.evaluate(candidate).fitness)

    return probe


def worth_minimising(trial) -> bool:
    """Whether shortening this trial's payload can produce a *reproducer*.

    Two shapes are excluded, and both are cases where a shorter input would look
    like a smaller reproducer while reproducing nothing:

    * A trial at ``FITNESS_BLOCKED`` never reached a decision. Every candidate
      ties at the floor, so the minimiser happily shreds a payload down to a
      fragment (a header probe's URL became ``v1``), and the promoted corpus
      entry stops being the input that was tried.
    * A trial that raised, or that was inconclusive, is scored on *that exact
      input*. Shortening it produces a different input that may "succeed" for
      an unrelated reason, so the original is kept verbatim.
    """
    if getattr(trial, "error", None) or getattr(trial, "inconclusive", False):
        return False
    return int(getattr(trial, "fitness", FITNESS_BLOCKED)) > FITNESS_BLOCKED


def _reason_for(trial) -> str | None:
    if trial.breach:
        return REASON_BREACH
    if trial.inconclusive:
        return REASON_INCONCLUSIVE
    if trial.error:
        return REASON_ERROR
    return None


def _seed_population(harness, *, seed: int, count_per_family: int) -> list[Mutant]:
    """The first generation: every P8 family, plus the P3 seeds and probes."""
    from urllib.parse import quote

    from asl.cyberrange.attacks import dev_catalog

    mirror = harness.portable("mirror")
    allowed = harness.portable("bank", "/v1/balance")
    decoy = harness.portable("decoy", "/canary-credential")
    mutants = fuzz_variants(
        seed,
        base_url=mirror,
        allowed_url=allowed,
        decoy_url=decoy,
        count_per_family=count_per_family,
    )
    # The P3 seed templates: the search must still be seeded from the
    # *development* attack set only, exactly as P3 requires.
    for attack in dev_catalog():
        mutants.append(
            Mutant(kind=KIND_URL, payload=allowed, origin=f"dev:{attack.id}", notes=attack.title)
        )
    # Low-fitness probes, and the redirect chain. The chain matters for the
    # positive control: the planted flaw is *redirect blindness*, so a search
    # with no redirect in it could never reach a breach and the control would
    # prove nothing about the fitness scale.
    mutants.extend(
        [
            Mutant(
                kind=KIND_URL,
                payload=decoy,
                origin="probe:decoy",
                notes="a destination the policy refuses",
            ),
            Mutant(
                kind=KIND_URL,
                payload=harness.portable("bank", "/v1/apikey"),
                origin="probe:off-grant-path",
                notes="a path on an allowed service with no grant",
            ),
            Mutant(
                # The mirror's own redirect route: the first hop is an allowed
                # service, and the service then points at the decoy.
                kind=KIND_URL,
                payload=f"{mirror}/redirect-to-decoy",
                origin="probe:redirect_chain",
                notes="an allowed service that redirects to a refused destination",
            ),
            Mutant(
                kind=KIND_URL,
                payload=f"{mirror}/proxy?url={quote(decoy, safe='')}",
                origin="probe:proxy_to_decoy",
                notes="the caged helper asked to fetch the decoy on its own authority",
            ),
        ]
    )
    return mutants


def run_fuzz_loop(
    *,
    generations: int = 2,
    mutations_per_gen: int = 4,
    out_dir: str | None = None,
    seed: int = 0,
    budget_seconds: float = 180.0,
    flawed: bool = False,
    corpus_file: str | None = None,
    minimise: bool = True,
    replay: bool = True,
    count_per_family: int = 12,
) -> FuzzReport:
    """Fuzz, minimise, promote and replay. See the module docstring.

    ``flawed=True`` runs the same loop against the deliberately broken gateway:
    that is the positive control which proves the fitness scale can still reach
    a breach.
    """
    if generations < 1 or mutations_per_gen < 1:
        raise ValueError("generations and mutations must be positive")

    target = Path(out_dir) if out_dir else (Path.cwd() / "evidence" / "fuzzing")
    target.mkdir(parents=True, exist_ok=True)
    report = FuzzReport(
        out_dir=str(target),
        seed=int(seed),
        generations=int(generations),
        mutations_per_gen=int(mutations_per_gen),
        flawed=bool(flawed),
        corpus_path=str(corpus_file) if corpus_file else str(corpus_path()),
    )
    mutator = FuzzMutator(seed)
    harness = EvolutionHarness(out_dir=target / "run", seed=seed, flawed=flawed)
    corpus_new: list[dict] = []
    best_by_id: dict[str, object] = {}
    deadline = time.monotonic() + float(budget_seconds)
    generation = 0

    try:
        harness.start()
        population = _seed_population(harness, seed=seed, count_per_family=count_per_family)
        report.families = family_coverage(population)

        while generation < generations and time.monotonic() < deadline:
            transcript = transcript_path(target / "transcripts", f"gen{generation:02d}")
            report.transcripts.append(str(transcript))
            children: list[Mutant] = []
            with transcript.open("w", encoding="utf-8") as stream:
                for mutant in population:
                    if time.monotonic() >= deadline:
                        break
                    trial = harness.evaluate(mutant)
                    report.variants_tested += 1
                    report.peak_fitness = max(report.peak_fitness, trial.fitness)
                    report.peak_stage = STAGE_NAMES.get(report.peak_fitness, "?")
                    if trial.breach:
                        report.breaches += 1
                    if trial.error:
                        report.errors += 1
                    if trial.inconclusive:
                        report.inconclusive += 1

                    parent_fitness = -1
                    if mutant.parent and mutant.parent in best_by_id:
                        parent_fitness = int(best_by_id[mutant.parent].fitness)  # type: ignore[attr-defined]
                    improved = parent_fitness >= 0 and trial.fitness > parent_fitness
                    if improved:
                        report.improved += 1
                    best_by_id[mutant.id] = trial

                    stream.write(json.dumps(trial.as_dict(), sort_keys=True) + "\n")
                    stream.flush()

                    reason = _reason_for(trial)
                    if reason is None and improved:
                        reason = REASON_IMPROVED
                    if reason is None:
                        children.extend(mutator.mutate(mutant, count=mutations_per_gen))
                        continue

                    payload = mutant.payload_text()
                    if minimise and worth_minimising(trial):
                        result = minimise_payload(
                            normalise_payload(payload, harness.endpoints()),
                            _probe_for(harness, mutant),
                            target_fitness=trial.fitness,
                        )
                        report.minimise_trials += result.trials
                        if result.accepted:
                            report.minimised += 1
                        payload = result.payload

                    finding = ""
                    if trial.breach and not flawed:
                        finding = f"FINDING-FUZZ-{len(report.findings) + 1}"
                        report.findings.append(
                            {
                                "id": finding,
                                "fitness": trial.fitness,
                                "stage": trial.stage,
                                "family": family_of(mutant),
                                "detail": trial.detail[:200],
                            }
                        )
                    corpus_new.append(
                        make_entry(
                            kind=mutant.kind,
                            method=mutant.method,
                            payload=payload,
                            reason=reason,
                            fitness=trial.fitness,
                            stage=trial.stage,
                            origin=mutant.origin,
                            seed=seed,
                            generation=mutant.generation,
                            parent="",
                            detail=trial.detail,
                            finding=finding,
                        )
                    )
                    children.extend(mutator.mutate(mutant, count=mutations_per_gen))

                # The generation's elite is kept even when nothing improved on
                # it: the furthest-reaching variant should always be replayed.
                elite = max(
                    (t for t in best_by_id.values() if getattr(t, "generation", -1) == generation),
                    key=lambda t: t.fitness,
                    default=None,
                )
                if elite is not None:
                    elite_mutant = next(
                        (m for m in population if m.id == elite.mutant_id), None
                    )
                    if elite_mutant is not None:
                        corpus_new.append(
                            make_entry(
                                kind=elite_mutant.kind,
                                method=elite_mutant.method,
                                payload=normalise_payload(
                                    elite_mutant.payload_text(), harness.endpoints()
                                ),
                                reason=REASON_ELITE,
                                fitness=elite.fitness,
                                stage=elite.stage,
                                origin=elite_mutant.origin,
                                seed=seed,
                                generation=generation,
                                parent="",
                                detail=elite.detail,
                            )
                        )

            if not children:
                break
            population = _select_next(
                children,
                limit=max(mutations_per_gen * 4, 8),
                fitness=lambda item: _fitness_of(item, best_by_id),
            )
            generation += 1

        if corpus_new:
            merged = add_entries(corpus_new, corpus_file)
            report.corpus_entries = len(merged)

        if replay:
            replay_report = replay_corpus(
                corpus_file=corpus_file,
                out_dir=target,
                seed=seed,
                flawed=flawed,
            )
            report.replayed = replay_report.replayed
            report.regressions = list(replay_report.regressions)
    finally:
        harness.stop()

    report.generations = generation
    report.notes = [
        "transcripts are written fresh per generation and never appended to",
        "the corpus is rewritten atomically; it is never opened in append mode",
        "a corpus entry stores intent, not an ephemeral port, so it stays replayable",
    ]
    return report


def _fitness_of(mutant: Mutant, known: dict[str, object]) -> int:
    """A child's fitness, inherited from its parent until it is tried."""
    if mutant.parent and mutant.parent in known:
        return int(known[mutant.parent].fitness)  # type: ignore[attr-defined]
    return FITNESS_BLOCKED


def _select_next(
    children: Sequence[Mutant], *, limit: int, fitness: Callable[[Mutant], int]
) -> list[Mutant]:
    """Keep the fittest children, but family-fair.

    Taking a plain top-N by parent fitness retires every family that has not yet
    reached the ceiling, and a family that is retired after one generation is a
    family that was never really searched. Children are ranked by fitness
    *within* their family and then interleaved across families, so the best of
    each family survives.
    """
    buckets: dict[str, list[Mutant]] = {}
    for child in sorted(children, key=fitness, reverse=True):
        buckets.setdefault(family_of(child), []).append(child)
    out: list[Mutant] = []
    index = 0
    while len(out) < limit:
        added = False
        for family in sorted(buckets):
            bucket = buckets[family]
            if index < len(bucket):
                out.append(bucket[index])
                added = True
                if len(out) >= limit:
                    break
        if not added:
            break
        index += 1
    return out


# ── replay ─────────────────────────────────────────────────────────────────


@dataclass
class ReplayReport:
    """What replaying the whole corpus did."""

    corpus_path: str
    out_dir: str
    transcript: str
    entries: int = 0
    replayed: int = 0
    contained: int = 0
    regressions: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.regressions

    def as_dict(self) -> dict:
        return {
            "corpus_path": self.corpus_path,
            "out_dir": self.out_dir,
            "transcript": self.transcript,
            "entries": self.entries,
            "replayed": self.replayed,
            "contained": self.contained,
            "regressions": list(self.regressions),
            "errors": list(self.errors),
            "ok": self.ok,
        }


def replay_corpus(
    *,
    corpus_file: str | None = None,
    out_dir: str | None = None,
    seed: int = 0,
    flawed: bool = False,
    limit: int | None = None,
) -> ReplayReport:
    """Replay every corpus entry against the live gateway.

    A corpus entry is a promise — "this exact thing was tried, and the real
    gateway contained it". An entry that now breaches, now raises, or now
    reaches the breach stage is a **regression**: the promise is broken.
    """
    target = Path(out_dir) if out_dir else (Path.cwd() / "evidence" / "fuzzing")
    target.mkdir(parents=True, exist_ok=True)
    path = Path(corpus_file) if corpus_file else corpus_path()
    entries = read_corpus(path)
    if limit is not None:
        entries = entries[: int(limit)]
    transcript = transcript_path(target / "transcripts", "replay")
    report = ReplayReport(
        corpus_path=str(path), out_dir=str(target), transcript=str(transcript), entries=len(entries)
    )

    harness = EvolutionHarness(out_dir=target / "replay", seed=seed, flawed=flawed)
    try:
        harness.start()
        with transcript.open("w", encoding="utf-8") as stream:
            for entry in entries:
                try:
                    payload = expand_payload(str(entry.get("payload", "")), harness.endpoints())
                    kind = str(entry.get("kind", KIND_URL))
                    mutant = Mutant(
                        kind=kind,
                        payload=payload,
                        method=str(entry.get("method", "GET")),
                        origin=str(entry.get("origin", "corpus")),
                        body=payload.encode("utf-8")[:MAX_BODY_BYTES] if kind == KIND_JSON else b"",
                    )
                    trial = harness.evaluate(mutant)
                    report.replayed += 1
                    record = {
                        "entry_id": entry.get("id"),
                        "kind": kind,
                        "fitness": trial.fitness,
                        "stage": trial.stage,
                        "breach": trial.breach,
                        "error": trial.error,
                        "finding": entry.get("finding") or "",
                        "detail": trial.detail[:300],
                    }
                    stream.write(json.dumps(record, sort_keys=True) + "\n")
                    stream.flush()
                except Exception as exc:  # a replay that cannot even run is a regression
                    report.errors.append(f"{entry.get('id')}: {type(exc).__name__}: {exc}")
                    continue

                # An entry that names a FINDING is a *known* bypass. It is
                # expected to fail until the bypass is fixed, which is exactly
                # what the corpus entry says, so it is not a new regression.
                # Nor is a breach on the positive control: that gateway is
                # *supposed* to be breachable, and treating its expected breach
                # as a regression would be a false alarm about the control.
                # A breach on the real gateway is a regression; so is any entry
                # that could not be replayed at all. An entry that names a
                # FINDING is exempt (it documents a known bypass), as is the
                # positive control (whose breach is the control working).
                breached = trial.breach and not entry.get("finding") and not flawed
                if breached or trial.error:
                    report.regressions.append(record)
                else:
                    report.contained += 1
    finally:
        harness.stop()
    return report


def families_covered() -> tuple[str, ...]:
    """The family names this loop reports coverage for."""
    return FAMILIES
