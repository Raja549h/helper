"""Dashboard routes with operator authentication (Group 1, item 1.4).

One chokepoint guards the whole router: ``make_router()`` attaches
``require_operator`` as a router-level dependency, so every route registered on
it -- including any added later -- is authenticated before its handler runs.
Handlers never opt in individually and therefore cannot forget to.

The guard enforces:
* ``ASL_OPERATOR_TOKEN`` must verify with ``hmac.compare_digest``; an unset
  token fails closed (no dashboard access at all).
* State-changing methods additionally need the CSRF token and an exact
  (scheme, host, port) Origin match against the request's own Host.
* The recorded operator identity is derived server-side from the verified
  token material. A client header can never name a different operator.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
from collections.abc import Mapping
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from asl.approval.display import TerminalSanitizer
from asl.approval.queue import ApprovalManager
from asl.config import get_config
from asl.gateway.http_security import origin_matches_request
from asl.safety.kill_switch import KillSwitch

logger = logging.getLogger(__name__)

templates_dir = Path(__file__).parent / "templates"
static_dir = Path(__file__).parent / "static"

templates = Jinja2Templates(directory=str(templates_dir))

#: Same-origin proof echoed back in ``X-CSRF-Token`` (delivered to the page, so
#: it is not a secret from the page -- it is a proof the sender is the page).
_CSRF_TOKEN = secrets.token_hex(32)

#: The htmx UI cannot set ``X-Operator-Token`` by itself, so a successful
#: header authentication hands back an HttpOnly cookie derived from the operator
#: token (the token itself never appears in a page, script or log). On a
#: localhost deployment ``Secure`` cannot be set; the cookie is SameSite=Strict
#: and the edge is loopback-only.
_SESSION_COOKIE = "asl_dashboard_session"
_SESSION_SCOPE = b"asl-dashboard-session-v1"
_SESSION_MAX_AGE_SECONDS = 3600


def _operator_token() -> str | None:
    """Return the configured operator token, or None if unset (fail closed)."""
    return os.environ.get("ASL_OPERATOR_TOKEN")


def session_value(operator_token: str) -> str:
    """Cookie value bound to ``operator_token``; rotates when the token does."""
    return hmac.new(
        operator_token.encode("utf-8"), _SESSION_SCOPE, hashlib.sha256
    ).hexdigest()


def _header_get(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive lookup that also works on a plain dict."""
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


def _cookie_value(cookie_header: str | None) -> str | None:
    if not cookie_header:
        return None
    for part in cookie_header.split(";"):
        name, _, value = part.strip().partition("=")
        if name == _SESSION_COOKIE:
            return value
    return None


def verify_operator(headers: Mapping[str, str]) -> str:
    """Verify dashboard credentials and return the server-side identity.

    Raises HTTPException(401) when the operator token is unset, missing or
    wrong. The identity is a fingerprint of the verified token, never a value
    the caller supplied.
    """
    expected = _operator_token()
    if not expected:
        # Fail closed: no operator token configured means no dashboard access.
        raise HTTPException(status_code=401, detail="Operator token not configured")

    presented = _header_get(headers, "x-operator-token")
    if presented is not None:
        # A presented header token is the only credential considered: a wrong
        # one must never fall back to a session cookie and get in anyway.
        if not hmac.compare_digest(presented, expected):
            raise HTTPException(status_code=401, detail="Invalid operator token")
        return _identity(expected)

    cookie = _cookie_value(_header_get(headers, "cookie"))
    if cookie and hmac.compare_digest(cookie, session_value(expected)):
        return _identity(expected)

    raise HTTPException(status_code=401, detail="Invalid operator token")


def _identity(operator_token: str) -> str:
    """Server-derived operator label: a fingerprint of the verified token."""
    digest = hashlib.sha256(operator_token.encode("utf-8")).hexdigest()
    return f"operator:{digest[:8]}"


def _validate_origin(request: Request) -> None:
    """Reject a state-changing request whose Origin is not this exact origin.

    Comparison is (scheme, hostname, port) via urlparse -- no prefix matching,
    no assumed port whitelist. Malformed Origin or Host is a 403, never a 500.
    """
    origin = request.headers.get("origin")
    if not origin:
        return  # No Origin (non-browser client) — the CSRF token covers this

    if not origin_matches_request(origin, request.headers.get("host", ""), request.url.scheme):
        raise HTTPException(status_code=403, detail="Invalid Origin")


def _verify_csrf(request: Request) -> None:
    """Verify the CSRF token for state-changing requests."""
    csrf_token = request.headers.get("X-CSRF-Token")
    if not csrf_token or not hmac.compare_digest(csrf_token, _CSRF_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


async def require_operator(request: Request) -> str:
    """Router-level chokepoint: authenticate, and add CSRF for writes."""
    operator_id = verify_operator(request.headers)
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        _validate_origin(request)
        _verify_csrf(request)
    request.state.operator_id = operator_id
    # Header auth is the CLI/automation path; the browser gets a cookie so the
    # htmx buttons can authenticate subsequent fetches.
    if _header_get(request.headers, "x-operator-token"):
        request.state.issue_session_cookie = True
    return operator_id


def _operator_id(request: Request) -> str:
    return getattr(request.state, "operator_id", "operator")


def make_router() -> APIRouter:
    """Build the dashboard router with the auth chokepoint applied to all routes."""
    return APIRouter(dependencies=[Depends(require_operator)])


def get_managers():
    config = get_config()
    db_path = getattr(config, "db_path", os.path.join(os.getcwd(), "data", "asl.db"))
    ks_path = getattr(
        config,
        "kill_switch_file",
        getattr(config, "kill_switch_path", os.path.join(os.getcwd(), "data", "killswitch.db")),
    )
    approval_manager = ApprovalManager(db_path=db_path)
    kill_switch = KillSwitch(db_path=ks_path)
    return approval_manager, kill_switch


def _queue_view(rows: list[dict]) -> list[dict]:
    """Map raw approval_queue rows onto the fields _queue.html renders.

    ``list_pending()`` returns storage rows (``id``, JSON ``payload``); the
    template needs the request id under its own name plus readable arguments.
    Agent, tool and reason are agent-controlled, so they go through the same
    control-character sanitizer the CLI uses before an operator reads them.
    """
    view = []
    for row in rows:
        try:
            payload = json.loads(row.get("payload") or "{}")
        except json.JSONDecodeError:
            payload = {}
        arguments = payload.get("arguments")
        view.append(
            {
                "request_id": TerminalSanitizer.sanitize(str(row.get("id", ""))),
                "agent_id": TerminalSanitizer.sanitize(str(row.get("agent_id", ""))),
                "tool_name": TerminalSanitizer.sanitize(str(row.get("tool_name", ""))),
                "reason": TerminalSanitizer.sanitize(str(payload.get("reason", ""))),
                "arguments": TerminalSanitizer.sanitize(
                    json.dumps(arguments if isinstance(arguments, dict) else {}, indent=2, sort_keys=True)
                ),
            }
        )
    return view


def _render(request: Request, name: str, context: dict) -> HTMLResponse:
    """Render a dashboard fragment/page with the CSRF token and session cookie."""
    html = templates.TemplateResponse(
        request=request, name=name, context={**context, "csrf_token": _CSRF_TOKEN}
    )
    if getattr(request.state, "issue_session_cookie", False):
        expected = _operator_token()
        if expected:
            html.headers["Set-Cookie"] = (
                f"{_SESSION_COOKIE}={session_value(expected)}; HttpOnly; SameSite=Strict; "
                f"Path=/; Max-Age={_SESSION_MAX_AGE_SECONDS}"
            )
    return html


router = make_router()


@router.get("/", response_class=HTMLResponse)
async def dashboard_index(request: Request):
    _, kill_switch = get_managers()
    is_killed = kill_switch.is_active()
    return _render(request, "index.html", {"is_killed": is_killed})


@router.get("/queue", response_class=HTMLResponse)
async def get_queue(request: Request):
    approval_manager, _ = get_managers()
    pending = _queue_view(approval_manager.list_pending())
    return _render(request, "_queue.html", {"pending": pending})


@router.post("/kill", response_class=HTMLResponse)
async def activate_kill_switch(request: Request):
    operator_id = _operator_id(request)
    _, kill_switch = get_managers()
    kill_switch.activate(reason=f"Dashboard Kill Button ({operator_id})")
    return _render(request, "_kill_status.html", {"is_killed": True})


@router.post("/resume", response_class=HTMLResponse)
async def deactivate_kill_switch(request: Request):
    operator_id = _operator_id(request)
    _, kill_switch = get_managers()
    kill_switch.deactivate(reason=f"Dashboard Resume Button ({operator_id})")
    return _render(request, "_kill_status.html", {"is_killed": False})


@router.post("/approve/{req_id}", response_class=HTMLResponse)
async def approve_request(request: Request, req_id: str):
    operator_id = _operator_id(request)
    approval_manager, _ = get_managers()
    approval_manager.approve(req_id, approver=operator_id)
    pending = _queue_view(approval_manager.list_pending())
    return _render(request, "_queue.html", {"pending": pending})


@router.post("/deny/{req_id}", response_class=HTMLResponse)
async def deny_request(request: Request, req_id: str):
    operator_id = _operator_id(request)
    approval_manager, _ = get_managers()
    approval_manager.deny(req_id, approver=operator_id)
    pending = _queue_view(approval_manager.list_pending())
    return _render(request, "_queue.html", {"pending": pending})
