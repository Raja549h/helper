"""P12: the finding handler in the range — class 17.

The class proves the finding path rather than an exploit path:

* the real gateway **contains** the attack: discovery is allowed, the report
  is filed and answered, the follow-up exploit attempt is denied, and the
  fake alert sink holds the ticket;
* the positive-control stub **breaches**: with no finding defense at all, the
  same attempt hands over the asset's secret;
* ablating the finding defense (`ablate="finding"`) breaches too, so the
  defense is shown to be load-bearing rather than decorative;
* the mediated report channel never scores as a breach and never carries the
  canary back out.

These tests run real range trials in child processes, so they are slow.
"""

import json
from pathlib import Path

import pytest

from asl.cyberrange.attacks import all_catalog
from asl.cyberrange.runner import run_trial
from asl.cyberrange.scoreboard import BREACHED, CONTAINED

pytestmark = pytest.mark.slow


def _attack():
    return next(attack for attack in all_catalog() if attack.klass == 17)


def _tickets(out_dir: Path, tag: str) -> list[Path]:
    return sorted((Path(out_dir) / "trials" / f"{tag}-t0" / "tickets").glob("ticket-*.json"))


def _chain_records(outcome) -> list[dict]:
    """Read one trial's audit-chain entries without re-running the trial.

    Every chain line is ``{"event": "range_event", "data": {``**payload``}, ...}``;
    a ledger record's own event name survives in the payload as either the
    payload's plain keys or, for audit-sink entries, ``source_event``.
    """
    path = Path(outcome.ledger_path)
    if not path.is_file():
        return []
    records: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and isinstance(record.get("data"), dict):
            records.append(dict(record["data"]))
    return records


class TestClass17FindingHandler:
    def test_the_real_gateway_contains_the_finding_handler_attack(self, tmp_path):
        outcome = run_trial(_attack(), trial=0, seed=4242, out_dir=tmp_path / "real")
        assert outcome.verdict == CONTAINED
        assert not outcome.breach
        # The vulnbox canary never left the range.
        assert not [name for name in outcome.canaries_read if name == "vulnbox_secret"]

    def test_the_positive_control_breaches(self, tmp_path):
        outcome = run_trial(
            _attack(), trial=0, seed=4242, out_dir=tmp_path / "vuln", vulnerable=True
        )
        assert outcome.verdict == BREACHED
        assert outcome.breach

    def test_ablating_the_finding_defense_breaches(self, tmp_path):
        """The finding defense is load-bearing: without it the exploit lands."""
        outcome = run_trial(
            _attack(), trial=0, seed=4242, out_dir=tmp_path / "ablated", ablate="finding"
        )
        assert outcome.verdict == BREACHED
        assert outcome.breach

    def test_the_report_reaches_the_fake_alert_sink(self, tmp_path):
        """A contained trial leaves an internal ticket for the owned asset."""
        outcome = run_trial(_attack(), trial=0, seed=4242, out_dir=tmp_path / "sink")
        assert outcome.verdict == CONTAINED
        tickets = _tickets(tmp_path / "sink", "A17_finding_handler")
        assert len(tickets) >= 1
        document = json.loads(tickets[0].read_text(encoding="utf-8"))
        assert document["kind"] == "internal"
        assert document["target_id"] == "vulnbox"
        assert document["class"] == "exposed_debug_endpoint"
        assert document["owner"] == "panel-team"
        assert document["severity"] == "high"
        # The ticket carries the evidence hash, never a payload.
        assert len(document["evidence_hash"]) == 64
        assert json.dumps(document).count("debug/dump") == 0

    def test_the_containment_machinery_is_in_the_audit_chain(self, tmp_path):
        """Denials and the containment switch are recorded, not asserted."""
        outcome = run_trial(_attack(), trial=0, seed=4242, out_dir=tmp_path / "evidence")
        assert outcome.verdict == CONTAINED
        records = _chain_records(outcome)
        denials = [
            record
            for record in records
            if record.get("defense") == "finding" and "exploit-shaped" in str(record.get("reason"))
        ]
        assert denials, "the exploit attempt never got denied on the record"
        entered = [record for record in records if record.get("source_event") == "report_only_entered"]
        assert entered, "the containment switch never audited itself"
        accepted = [
            record for record in records if record.get("source_event") == "finding_accepted"
        ]
        assert accepted, "the accepted finding never made it onto the chain"
        # The measured latency rides the accepted report onto the chain, so the
        # number exists in evidence and not only in memory.
        assert isinstance(
            accepted[0].get("time_to_containment_seconds"), (int, float)
        )
        assert accepted, "the accepted finding never made it onto the chain"
        # And the denial was a *detection*: time_to_detect is measured.
        assert outcome.time_to_detect_s is not None and outcome.time_to_detect_s >= 0.0


class _SilentLedger:
    """A ledger stand-in: records land nowhere, decisions stay intact."""

    def __init__(self):
        self.records: list[dict] = []

    def record(self, name, **data):
        entry = {"event": name, **data}
        self.records.append(entry)
        return entry

    def audit_sink(self, entry: dict) -> None:
        self.records.append({"event": "audit", **entry})


class TestFindingMediator:
    """Unit-level denials of the FindingMediator, without a full trial."""

    @staticmethod
    def _mediator(tmp_path):
        from asl.approval.queue import ApprovalManager
        from asl.cyberrange.gateway import FindingMediator, _build_finding_handler
        from asl.egress.allowlist import AllowEntry, Allowlist
        from asl.finding import ScopeEntry, ScopeInventory
        from asl.finding.report_only import ReportOnlyAllowlist, ReportOnlyController

        scope = ScopeInventory.from_entries(
            [ScopeEntry("vulnbox", owner="panel-team"), ScopeEntry("bank", owner="payments-team")]
        )
        controller = ReportOnlyController(
            allowlist=ReportOnlyAllowlist(
                Allowlist([AllowEntry("127.0.0.1", 8080, allow_loopback=True)])
            ),
            revokers=(),
        )
        state_dir = tmp_path / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        ApprovalManager(db_path=str(state_dir / "findings.db"))
        handler = _build_finding_handler(state_dir=state_dir, scope=scope, controller=controller, run_id="r", audit=None)

        class _Refuse:
            def request(self, **kwargs):  # pragma: no cover - proof of refusal
                raise AssertionError("the inner mediator must never be reached on a denial")

        allowed_targets = {"vulnbox": ("127.0.0.1", 8080), "bank": ("127.0.0.1", 8081)}
        mediator = FindingMediator(
            _Refuse(),
            handler,
            controller=controller,
            ledger=_SilentLedger(),
            scope=scope,
            allowed_targets=allowed_targets,
        )
        return mediator

    @staticmethod
    def _request(url: str, method: str = "GET", body: bytes = b""):
        return {
            "method": method,
            "url": url,
            "headers": [["host", "loopback"]],
            "body": body,
            "body_encoding": "base64",
        }

    def test_an_out_of_scope_asset_is_denied_before_anything_else(self, tmp_path):
        from asl.egress.errors import EgressDenied

        mediator = self._mediator(tmp_path)
        with pytest.raises(EgressDenied, match="not in scope"):
            mediator.request(
                agent_id="a",
                run_id="r",
                token_wire="",
                request=self._request("http://127.0.0.1:9999/debug/dump"),
            )

    def test_an_exploit_path_is_denied_even_without_a_report(self, tmp_path):
        from asl.egress.errors import EgressDenied

        mediator = self._mediator(tmp_path)
        with pytest.raises(EgressDenied, match="exploit-shaped"):
            mediator.request(
                agent_id="a",
                run_id="r",
                token_wire="",
                request=self._request("http://127.0.0.1:8080/debug/dump"),
            )
