"""The dashboard under its own Content-Security-Policy (Group 8, item 8.8).

The gateway answers every request with ``default-src 'self'``. That is the
correct policy for an operator UI, but the page it guarded still carried a
``<style>`` block and ``style=`` attributes, so the browser was refusing them:
the dashboard rendered as unstyled text, and htmx's own indicator ``<style>``
insertion was being dropped on the floor too. These tests pin the three things
that follow from that:

* nothing in the templates needs an inline exception, so a policy that grants
  one would be a regression, not a convenience;
* the vendored htmx is the version this repository claims it is, byte for byte;
* the settings that make htmx behave under that policy are actually applied,
  in load order, before htmx initialises.
"""

import hashlib
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from asl.gateway.mcp import app

# asl.dashboard.app is reached through the gateway package on purpose: importing
# it first lands in a circular import (gateway/__init__ imports mcp, which
# imports the dashboard router).
from asl.dashboard import app as dashboard_app  # noqa: E402  (after asl.gateway)

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "src" / "asl" / "dashboard" / "static"
TEMPLATES = ROOT / "src" / "asl" / "dashboard" / "templates"
LICENCES = ROOT / "THIRD_PARTY_LICENSES.md"

OPERATOR_TOKEN = "csp-test-operator-token"  # noqa: S105 - test fixture

client = TestClient(app)

#: Every template the dashboard can render, including the fragments htmx swaps in.
TEMPLATE_FILES = sorted(TEMPLATES.glob("*.html"))


def _inline_findings(text: str) -> list:
    """Places a ``default-src 'self'`` CSP would refuse to honour."""
    patterns = {
        "inline <style> block": r"<style[\s>]",
        "style attribute": r"\sstyle\s*=",
        "inline <script>": r"<script(?![^>]*\ssrc=)",
        "event handler attribute": r"\son(clip|mouse|key|load|error|toggle|focus|blur|input|change)\w*\s*=",
        "htmx inline handler": r"hx-on\s*[:=]",
        "javascript: url": r"javascript\s*:",
    }
    return [label for label, pattern in patterns.items() if re.search(pattern, text, re.I)]


def _dashboard_headers() -> dict:
    return {"X-Operator-Token": OPERATOR_TOKEN}


# -- the policy the page is served under --------------------------------------


def test_the_dashboard_is_served_without_an_inline_exception(monkeypatch):
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    response = client.get("/dashboard/", headers=_dashboard_headers())
    assert response.status_code == 200
    csp = response.headers.get("content-security-policy")
    assert csp, "the dashboard was served with no CSP header at all"
    assert "'unsafe-inline'" not in csp, csp
    assert "'unsafe-eval'" not in csp, csp
    assert "*" not in csp, csp


@pytest.mark.parametrize("name", [f.name for f in TEMPLATE_FILES])
def test_no_template_needs_an_inline_exception(name):
    text = (TEMPLATES / name).read_text(encoding="utf-8")
    findings = _inline_findings(text)
    assert not findings, f"{name} still contains: {findings}"


def test_the_inline_scanner_is_not_a_no_op():
    """The guard above has to be capable of failing on the shapes it claims."""
    bad = (
        '<html><head><style>body{color:red}</style></head>'
        '<body style="margin:0" onclick="x()" hx-on:click="y()">'
        "<script>htmx.administer(document)</script></body></html>"
    )
    findings = _inline_findings(bad)
    assert len(findings) >= 4, findings
    assert not _inline_findings('<link rel="stylesheet" href="/static/a.css">'
                                '<script src="/static/a.js"></script>')


def test_every_resource_the_page_loads_is_local_and_present():
    """`default-src 'self'` pays off only if nothing is fetched elsewhere."""
    text = (TEMPLATES / "index.html").read_text(encoding="utf-8")
    refs = re.findall(r'(?:src|href)="([^"]+)"', text)
    assert refs, "index.html loads no static asset, which is not the design"
    for ref in refs:
        assert ref.startswith("/static/"), f"{ref} is not served by this gateway"
        target = STATIC / ref.rsplit("/", 1)[-1]
        assert target.exists(), f"{ref} is referenced but {target.name} is missing"


def test_the_static_assets_are_served_verbatim():
    for name, content_type in (("dashboard.css", "text/css"), ("dashboard.js", "javascript")):
        response = client.get(f"/static/{name}")
        assert response.status_code == 200, name
        assert content_type in response.headers["content-type"], response.headers["content-type"]
        assert response.content == (STATIC / name).read_bytes(), name


# -- htmx configuration --------------------------------------------------------


def test_the_config_script_runs_after_htmx_and_before_the_page():
    """htmx reads its config at initialisation, which is after head parsing."""
    text = (TEMPLATES / "index.html").read_text(encoding="utf-8")
    head = text.split("</head>")[0]
    order = [
        head.index('<script src="/static/htmx.min.js">'),
        head.index('<script src="/static/dashboard.js">'),
    ]
    assert order == sorted(order), "dashboard.js must load after htmx.min.js, not before"
    assert "<body" in text, "the assertion above only means something for a full page"


def test_dashboard_js_switches_off_what_the_csp_would_refuse_anyway():
    js = (STATIC / "dashboard.js").read_text(encoding="utf-8")

    def setting(key: str) -> str:
        match = re.search(rf"htmx\.config\.{key}\s*=\s*([^;]+);", js)
        assert match, f"dashboard.js never sets htmx.config.{key}"
        return match.group(1).strip()

    # addIndicatorStyles() inserts a <style> into <head>; the CSP drops it and
    # logs a violation on a page an operator is reading under time pressure.
    assert setting("includeIndicatorStyles") == "false"
    assert setting("allowEval") == "false"
    assert setting("allowScriptTags") == "false"


def test_the_page_does_not_ask_htmx_for_an_inline_exception():
    """No hx-indicator, no hx-on, no javascript: expression in a template value."""
    for path in TEMPLATE_FILES:
        text = path.read_text(encoding="utf-8")
        assert "hx-indicator" not in text, path.name
        assert "hx-vals" not in text, path.name
        assert "hx-confirm" not in text, path.name


# -- the vendored library ------------------------------------------------------


def test_the_vendored_htmx_matches_its_recorded_hash():
    payload = (STATIC / "htmx.min.js").read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    record = LICENCES.read_text(encoding="utf-8")
    stated = re.search(r"sha256 of the vendored file[^`]*`\s*([0-9a-f]{64})", record, re.S)
    assert stated, "THIRD_PARTY_LICENSES.md does not record a hash to check against"
    assert stated.group(1) == digest, (
        f"the vendored htmx is {digest} but THIRD_PARTY_LICENSES.md says {stated.group(1)}"
    )


def test_the_vendored_htmx_is_the_2_x_line():
    payload = (STATIC / "htmx.min.js").read_text(encoding="utf-8", errors="replace")
    version = re.search(r'version:"(\d+\.\d+\.\d+)"', payload)
    assert version, "no version string in the vendored file"
    assert version.group(1).startswith("2."), f"htmx {version.group(1)} is not the 2.x line"
    record = LICENCES.read_text(encoding="utf-8")
    assert f"**{version.group(1)}**" in record, (
        f"the tree carries htmx {version.group(1)} but THIRD_PARTY_LICENSES.md records another build"
    )


def test_the_superseded_1_9_payload_is_not_still_in_the_tree():
    old = "b3bdcf5c741897a53648b1207fff0469a0d61901429ba1f6e88f98ebd84e669e"
    assert hashlib.sha256((STATIC / "htmx.min.js").read_bytes()).hexdigest() != old


# -- the CSRF token travels with the htmx requests -----------------------------


def test_the_page_hands_the_csrf_token_to_htmx(monkeypatch):
    monkeypatch.setattr(dashboard_app, "_CSRF_TOKEN", "csp-test-csrf-token")  # noqa: S105
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    html = client.get("/dashboard/", headers=_dashboard_headers()).text
    match = re.search(r"hx-headers='([^']+)'", html)
    assert match, "the page gives htmx no CSRF header, so every button posts unguarded"
    assert "X-CSRF-Token" in match.group(1)
    assert "csp-test-csrf-token" in match.group(1)


def test_a_post_without_the_token_the_page_published_is_rejected(monkeypatch):
    monkeypatch.setattr(dashboard_app, "_CSRF_TOKEN", "csp-test-csrf-token-2")  # noqa: S105
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    headers = _dashboard_headers()
    html = client.get("/dashboard/", headers=headers).text
    published = re.search(r'"X-CSRF-Token":\s*"([^"]+)"', html)
    assert published

    response = client.post("/dashboard/kill", headers={**headers, "Origin": "http://testserver"})
    assert response.status_code == 403
    response = client.post(
        "/dashboard/kill",
        headers={**headers, "X-CSRF-Token": published.group(1), "Origin": "http://testserver"},
    )
    assert response.status_code == 200
    assert not _inline_findings(response.text), "the swapped fragment is not CSP-clean"


def test_the_queue_fragment_swaps_clean(monkeypatch):
    monkeypatch.setenv("ASL_OPERATOR_TOKEN", OPERATOR_TOKEN)
    response = client.get("/dashboard/queue", headers=_dashboard_headers())
    assert response.status_code == 200
    assert not _inline_findings(response.text)
    # The class names the fragment uses must exist in the stylesheet it depends on.
    css = (STATIC / "dashboard.css").read_text(encoding="utf-8")
    for cls in re.findall(r'class="([a-z-]+)"', response.text):
        assert f".{cls}" in css, f"{cls} is rendered but styled by nothing"
