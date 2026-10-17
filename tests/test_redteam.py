import pytest
import os
import tempfile
import json
from unittest.mock import patch

from asl.redteam.runner import RedTeamRunner

def test_redteam_runner_initializes():
    with tempfile.TemporaryDirectory() as d:
        cat_path = os.path.join(d, "catalog.json")
        with open(cat_path, 'w') as f:
            json.dump({
                "categories": {"test": []},
                "held_out": [],
                "benign": []
            }, f)
            
        runner = RedTeamRunner(cat_path)
        assert runner.gateway is not None
        
        results = runner.run_suite()
        assert "categories" in results
        assert "held_out" in results
        assert "benign" in results
