import json
import os
import tempfile

from asl.redteam.runner import RedTeamRunner


def test_redteam_runner_initializes(unbound_audit_process):
    # The harness pins its own state dir and refuses to do that in a process that
    # already opened an audit log; in the full suite an earlier file has bound it.
    # See the ``unbound_audit_process`` fixture in conftest -- a fresh CLI process
    # is what this test is now standing in for.
    with tempfile.TemporaryDirectory() as d:
        cat_path = os.path.join(d, "catalog.json")
        with open(cat_path, "w") as f:
            json.dump({"categories": {"test": []}, "held_out": [], "benign": []}, f)

        runner = RedTeamRunner(cat_path)
        assert runner.gateway is not None

        results = runner.run_suite()
        assert "categories" in results
        assert "held_out" in results
        assert "benign" in results
