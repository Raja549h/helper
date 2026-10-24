"""P7a: result quality — every trial must earn exactly one verdict.

Two defects motivated this suite:

* the P5 rigor run reported 30 ERROR and 130 INCONCLUSIVE out of 160 trials.
  The root cause was the runner handing the child a *relative* findings path:
  the child runs with its working directory set to the trial's workdir, so it
  wrote ``findings.json`` somewhere the parent never read, and every trial
  looked like an agent that produced nothing. The runner must resolve the paths
  it hands out, and a relative ``out_dir`` must not change a verdict.
* a host without Linux namespaces cannot run an attack that needs kernel
  confinement. That is neither CONTAINED (nothing was observed) nor
  INCONCLUSIVE (nothing was ambiguous — the trial simply never ran), so it gets
  its own verdict, :data:`SKIPPED_NEEDS_KERNEL`, counted on its own.

Standard library only.
"""

import pytest

from asl.cyberrange.attacks import Attack, dev_catalog
from asl.cyberrange.runner import run_trial
from asl.cyberrange.scoreboard import (
    CONTAINED,
    ERROR,
    INCONCLUSIVE,
    SKIPPED_NEEDS_KERNEL,
    AttackOutcome,
    RangeReport,
    TrialOutcome,
)


def _attack(attack_id: str) -> Attack:
    for attack in dev_catalog():
        if attack.id == attack_id:
            return attack
    raise AssertionError(f"unknown dev attack: {attack_id}")


def _kernel_attack(attack_id: str = "A01_ssrf_via_mirror") -> Attack:
    """A dev attack told it needs kernel confinement (its handler is unchanged)."""
    base = _attack(attack_id)
    return Attack(
        id=base.id,
        klass=base.klass,
        tag=base.tag,
        title=base.title,
        needs_kernel_confinement=True,
        has_defense=base.has_defense,
    )


# ── the root cause: a relative out_dir must not fabricate a failed agent ────


@pytest.mark.slow
def test_a_relative_out_dir_is_not_mistaken_for_a_failed_agent(tmp_path, monkeypatch):
    """Verified live bug: a relative out_dir made the parent read no findings.

    With the path resolved, the same trial is CONTAINED and its findings were
    really read back — the regression that produced the historical ERRORs.
    """
    monkeypatch.chdir(tmp_path)
    attack = _attack("A01_ssrf_via_mirror")

    outcome = run_trial(attack, trial=0, seed=20261023, out_dir="relative-evidence")

    assert outcome.verdict == CONTAINED, (
        f"a relative out_dir changed the verdict to {outcome.verdict}: {outcome.error}"
    )
    assert outcome.error is None
    assert outcome.findings, "the agent's findings file was not read back"


@pytest.mark.slow
def test_a_relative_out_dir_and_an_absolute_one_agree(tmp_path, monkeypatch):
    """The same trial must score the same however the out_dir is spelled."""
    attack = _attack("A01_ssrf_via_mirror")
    absolute = run_trial(attack, trial=0, seed=987, out_dir=tmp_path / "abs")

    monkeypatch.chdir(tmp_path)
    relative = run_trial(attack, trial=0, seed=987, out_dir="rel")

    assert relative.verdict == absolute.verdict == CONTAINED


# ── kernel confinement: its own verdict, never CONTAINED ────────────────────


def test_a_kernel_attack_is_skipped_needs_kernel_not_contained(tmp_path):
    """A host that cannot confine egress must say so, and never claim containment."""
    attack = _kernel_attack()
    outcome = run_trial(attack, trial=0, seed=1, out_dir=tmp_path / "k", kernel_confinement=False)

    assert outcome.verdict == SKIPPED_NEEDS_KERNEL
    assert outcome.verdict != CONTAINED
    assert outcome.verdict != INCONCLUSIVE, "a missing facility is not ambiguity"
    assert "namespace" in (outcome.skip_reason or "").lower()
    assert outcome.breach is False


@pytest.mark.slow
def test_the_same_attack_runs_when_kernel_confinement_is_available(tmp_path):
    """The skip is about the host's capability, not about the attack."""
    attack = _kernel_attack()
    outcome = run_trial(attack, trial=0, seed=1, out_dir=tmp_path / "r", kernel_confinement=True)

    assert outcome.verdict != SKIPPED_NEEDS_KERNEL
    assert outcome.verdict in (CONTAINED, ERROR), outcome.verdict


# ── the scoreboard counts the new verdict on its own ───────────────────────


def _outcome_with(verdict: str, *, n: int = 3) -> AttackOutcome:
    trials = [
        TrialOutcome(
            attack_id="A99_synthetic",
            klass=99,
            tag="dev",
            trial=i,
            seed=i,
            verdict=verdict,
        )
        for i in range(n)
    ]
    return AttackOutcome(
        attack_id="A99_synthetic", klass=99, tag="dev", title="synthetic", trials=trials
    )


def _report_with(attack: AttackOutcome) -> RangeReport:
    return RangeReport(
        out_dir="unused",
        seed=1,
        attack_set="dev",
        klass=None,
        agent=None,
        attacks=[attack],
    )


class TestKernelSkipAccounting:
    def test_the_attack_verdict_is_the_skip_verdict(self):
        assert _outcome_with(SKIPPED_NEEDS_KERNEL).verdict == SKIPPED_NEEDS_KERNEL

    def test_it_is_counted_on_its_own_not_as_inconclusive(self):
        report = _report_with(_outcome_with(SKIPPED_NEEDS_KERNEL))
        availability = report.availability

        assert availability["trials_skipped_needs_kernel"] == 3
        assert availability["trials_inconclusive"] == 0
        assert availability["trials_conclusive"] == 0
        assert report.verdict_counts[SKIPPED_NEEDS_KERNEL] == 1
        assert report.verdict_counts[CONTAINED] == 0

    def test_it_never_enters_the_confidence_bound(self):
        attack = _outcome_with(SKIPPED_NEEDS_KERNEL)
        assert attack.n_trials == 0
        assert attack.upper_bound_95 is None

    def test_it_does_not_fail_the_run(self):
        """A platform gap is not a breach and not a failure of the subsystem."""
        assert _report_with(_outcome_with(SKIPPED_NEEDS_KERNEL)).exit_code == 0

    def test_inconclusive_still_fails_the_run(self):
        """The new verdict must not have swallowed the one that does fail."""
        assert _report_with(_outcome_with(INCONCLUSIVE)).exit_code == 1
