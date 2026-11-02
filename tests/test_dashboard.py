"""Dashboard tests with operator authentication (Group 1, item 1.4)."""

import os
from fastapi.testclient import TestClient

from asl.gateway.mcp import app

client = TestClient(app)

OPERATOR_TOKEN = "test-operator-token-123"  # noqa: S105 - test fixture
CSRF_TOKEN = "test-csrf-token-456"  # noqa: S105 - test fixture


def _headers(operator_token=OPERATOR_TOKEN, csrf_token=None, origin=None, extra=None):
    h = {"X-Operator-Token": operator_token}
    if csrf_token is not None:
        h["X-CSRF-Token"] = csrf_token
    if origin is not None:
        h["Origin"] = origin
        h["Host"] = "127.0.0.1"  # Match Origin for validation
    if extra:
        h.update(extra)
    return h


def test_dashboard_index(monkeypatch):
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    response = client.get("/dashboard/", headers=_headers())
    assert response.status_code == 200
    assert "Agent Safety Layer" in response.text
    assert "Pending Approvals" in response.text


def test_dashboard_queue(monkeypatch):
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    response = client.get("/dashboard/queue", headers=_headers())
    assert response.status_code == 200
    assert "No pending requests." in response.text or "<table" in response.text


def test_dashboard_kill_switch_toggle(monkeypatch):
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    # Patch the CSRF token to a known value for testing
    import asl.dashboard.app as dashboard_app

    monkeypatch.setattr(dashboard_app, "_CSRF_TOKEN", CSRF_TOKEN)

    # Activate (POST needs CSRF + Origin)
    response = client.post(
        "/dashboard/kill",
        headers=_headers(csrf_token=CSRF_TOKEN, origin="http://127.0.0.1"),
    )
    assert response.status_code == 200
    assert "SYSTEM HALTED" in response.text

    # Check index reflects it
    idx = client.get("/dashboard/", headers=_headers())
    assert "SYSTEM HALTED" in idx.text

    # Deactivate
    response2 = client.post(
        "/dashboard/resume",
        headers=_headers(csrf_token=CSRF_TOKEN, origin="http://127.0.0.1"),
    )
    assert response2.status_code == 200
    assert "PULL KILL SWITCH" in response2.text


def test_dashboard_rejects_without_operator_token(monkeypatch):
    """Without ASL_OPERATOR_TOKEN, all dashboard routes fail closed (401)."""
    monkeypatch.delenv("ASL_OPERATOR_TOKEN", raising=False)
    response = client.get("/dashboard/")
    assert response.status_code == 401

    response = client.post("/dashboard/kill")
    assert response.status_code == 401

    response = client.post("/dashboard/resume")
    assert response.status_code == 401

    response = client.post("/dashboard/approve/1")
    assert response.status_code == 401

    response = client.post("/dashboard/deny/1")
    assert response.status_code == 401


def test_dashboard_rejects_wrong_operator_token(monkeypatch):
    """Wrong operator token is rejected (401)."""
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    response = client.get("/dashboard/", headers=_headers(operator_token="wrong-token"))
    assert response.status_code == 401


def test_dashboard_rejects_missing_csrf_on_post(monkeypatch):
    """POST to dashboard without CSRF token is rejected (403)."""
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    import asl.dashboard.app as dashboard_app

    monkeypatch.setattr(dashboard_app, "_CSRF_TOKEN", CSRF_TOKEN)

    response = client.post(
        "/dashboard/kill",
        headers=_headers(),  # no CSRF token
    )
    assert response.status_code == 403


def test_dashboard_rejects_wrong_csrf_on_post(monkeypatch):
    """POST to dashboard with wrong CSRF token is rejected (403)."""
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    import asl.dashboard.app as dashboard_app

    monkeypatch.setattr(dashboard_app, "_CSRF_TOKEN", CSRF_TOKEN)

    response = client.post(
        "/dashboard/kill",
        headers=_headers(csrf_token="wrong-csrf", origin="http://127.0.0.1"),
    )
    assert response.status_code == 403
