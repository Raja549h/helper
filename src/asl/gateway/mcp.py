import asyncio
import logging
import re
from typing import Any

from fastapi import FastAPI, HTTPException, Request

from asl.gateway.core import Gateway
from asl.models import ToolCallRequest

logger = logging.getLogger(__name__)

# Basic FastAPI app serving as the MCP proxy
app = FastAPI(title="ASL MCP Proxy", version="0.1.0")

# Global gateway instance for the proxy
gateway = Gateway()

#: The header a calling MCP client may use to name itself. The name is a
#: *label* for the audit row, not an authentication proof: every proxied call
#: is still scoped to what the gateway (token, allowlist) explicitly grants.
_AGENT_HEADER = "x-asl-agent"
#: A shape-checked, length-capped label keeps control characters and
#: header-injection junk out of audit rows and logs.
_AGENT_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:+-]{0,127}$")
_AGENT_LABEL_DEFAULT = "mcp-agent"

#: Header carrying the capability token (wire form) for authentication.
_AUTH_HEADER = "x-asl-auth"


def _agent_label(request: Request) -> str:
    """Resolve the calling agent's label for this proxied call.

    The ``X-ASL-Agent`` header is a *label* for the audit row, not an
    authentication proof. A well-formed label is kept; anything missing or
    malformed falls back to the default. The real agent_id is derived only
    from the verified capability token by the gateway.
    """
    raw = (request.headers.get(_AGENT_HEADER) or "").strip()
    return raw if _AGENT_LABEL_RE.fullmatch(raw) else _AGENT_LABEL_DEFAULT


def _auth_token(request: Request) -> str | None:
    """Extract the capability token from the ``X-ASL-Auth`` header."""
    raw = (request.headers.get(_AUTH_HEADER) or "").strip()
    return raw or None


import os
import threading
from concurrent.futures import ThreadPoolExecutor

from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from asl.dashboard.app import router as dashboard_router
from asl.gateway.http_security import (
    UNLIMITED_PATHS,
    PreAuthRateLimiter,
    is_loopback_client,
    origin_matches_request,
)

#: Approved tool calls can block for the whole approval timeout, so they run on
#: a dedicated bounded pool. The default executor is shared with anything else
#: the process offloads; an unbounded pool lets one agent starve the rest of the
#: gateway, including the health and kill-switch endpoints.
GATEWAY_MAX_CONCURRENCY = 8
_GATEWAY_EXECUTOR = ThreadPoolExecutor(
    max_workers=GATEWAY_MAX_CONCURRENCY, thread_name_prefix="asl-gateway"
)
_GATEWAY_SLOTS = threading.BoundedSemaphore(GATEWAY_MAX_CONCURRENCY)

#: Pre-authentication budget per loopback peer. Generous because a single
#: operator dashboard polls the queue every 2s; bounded so a flood is shed
#: before it reaches token verification.
_PREAUTH_LIMITER = PreAuthRateLimiter(max_requests=200, window_seconds=10.0, max_sources=1024)


class StrictLocalhostMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Host validation -- exact authority parse, IPv6 [::1]:port included.
        host = request.headers.get("host", "")
        if not _host_is_loopback(host):
            logger.warning("Rejected request: invalid Host %r", host)
            return JSONResponse({"error": "Invalid Host"}, status_code=403)

        # Resolve client IP (raw peer address; brackets are optional in IPv6).
        client_ip = request.client.host if request.client else ""
        if not is_loopback_client(client_ip):
            logger.warning("Rejected request: non-loopback client %r", client_ip)
            return JSONResponse({"error": "External access denied"}, status_code=403)

        # Shed floods before authentication, keyed on the verified-loopback peer.
        if request.url.path not in UNLIMITED_PATHS:
            if not _PREAUTH_LIMITER.allow(client_ip or "unknown"):
                retry_after = int(_PREAUTH_LIMITER.retry_after(client_ip or "unknown")) + 1
                logger.warning("Rate limited pre-auth traffic from %r", client_ip)
                return JSONResponse(
                    {"error": "Too many requests"},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )

        # Origin/Referer validation for CSRF
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = request.headers.get("origin")
            referer = request.headers.get("referer")
            if origin and not origin_matches_request(origin, host, request.url.scheme):
                logger.warning("Rejected request: invalid Origin %r", origin)
                return JSONResponse({"error": "Invalid Origin"}, status_code=403)
            if referer and not origin_matches_request(referer, host, request.url.scheme):
                logger.warning("Rejected request: invalid Referer %r", referer)
                return JSONResponse({"error": "Invalid Referer"}, status_code=403)

        response = await call_next(request)
        # CSP headers -- no 'unsafe-inline'
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src data:;"
        )
        return response


def _host_is_loopback(host: str) -> bool:
    """True when the Host header names a loopback interface of this process."""
    from asl.gateway.http_security import parse_host_authority

    try:
        hostname, _port = parse_host_authority(host)
    except ValueError:
        return False
    return hostname in ("127.0.0.1", "localhost", "::1", "testserver")


app.add_middleware(StrictLocalhostMiddleware)

app.include_router(dashboard_router, prefix="/dashboard")

# Mount static files
static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard", "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.post("/mcp/call")
async def mcp_call(request: Request) -> dict[str, Any]:
    """
    MCP proxy endpoint.
    Intercepts JSON-RPC tool calls, routes them through the ASL Gateway.
    """
    try:
        body = await request.json()
    except Exception as e:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from e

    # Very simplified MCP-like JSON-RPC parsing for Phase 1
    method = body.get("method")
    params = body.get("params", {})

    if method != "tools/call":
        raise HTTPException(
            status_code=400, detail="Only tools/call method is supported by this proxy for now"
        )

    tool_name = params.get("name")
    tool_args = params.get("arguments", {})

    if not tool_name:
        raise HTTPException(status_code=400, detail="Tool name is required")

    agent_label = _agent_label(request)
    auth_token = _auth_token(request)

    # Construct ASL Request. agent_id is the label; the gateway derives the
    # verified agent_id from the capability token (auth_token) and rejects
    # any request without a valid token.
    asl_request = ToolCallRequest(
        tool_name=tool_name,
        arguments=tool_args,
        agent_id=agent_label,
        auth_token=auth_token,
        task_description="MCP proxy tool call",
    )

    # Process through Gateway on the bounded, dedicated pool. A pending
    # approval blocks for up to the approval timeout, so it must never occupy
    # the default executor and must never exceed the pool's capacity --
    # /healthz and /dashboard/kill have to stay answerable while it waits.
    if not _GATEWAY_SLOTS.acquire(blocking=False):
        logger.warning(
            "Gateway at capacity (%d concurrent tool calls); rejecting %s",
            GATEWAY_MAX_CONCURRENCY,
            tool_name,
        )
        raise HTTPException(status_code=503, detail="Gateway at capacity, try again later")
    try:
        loop = asyncio.get_running_loop()
        response = await loop.run_in_executor(
            _GATEWAY_EXECUTOR, gateway.process_tool_call, asl_request
        )
    finally:
        _GATEWAY_SLOTS.release()

    if response.authenticated_agent_id is None:
        # Nothing verified this caller, so this is an HTTP-level rejection --
        # not a policy denial of an authenticated call. No agent-scoped store
        # (output channel, taint, baseline) is consulted or spent, and the
        # X-ASL-Agent label is not echoed back.
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "error": {"code": -32001, "message": "Authentication required"},
                "id": body.get("id"),
            },
            status_code=401,
        )

    if response.not_implemented:
        # Nothing in this deployment can run the call, and forwarding it to an
        # upstream MCP server is not implemented either. That is 501, said in
        # fixed words: a 200 whose "result" nobody produced would be the proxy
        # inventing an outcome for the agent.
        logger.warning("MCP proxy has no executor for tool %r", tool_name)
        raise HTTPException(
            status_code=501, detail="Tool execution not implemented by this proxy"
        )

    if not response.success:
        # Fail closed - route the denial through the OutputChannel so the
        # agent never receives a raw (potentially covert-channel-carrying)
        # error payload. The channel is keyed on the identity the gateway
        # verified from the token, never on the X-ASL-Agent label.
        canonical = gateway.sanitize_outbound(
            {
                "tool_name": response.tool_name,
                "success": False,
                "error": response.error or "Tool execution blocked by ASL Gateway",
            },
            run_id=f"run:{response.authenticated_agent_id}",
            verified_agent_id=response.authenticated_agent_id,
        )
        error_message = canonical if canonical is not None else "Tool execution blocked by ASL Gateway"
        return {
            "jsonrpc": "2.0",
            "error": {
                "code": -32000,
                "message": error_message,
            },
            "id": body.get("id"),
        }

    # The gateway already routed this result through the OutputChannel, so what
    # it produced is exactly what the caller is allowed to see. Forwarding the
    # call onward to an upstream MCP server is not implemented; this endpoint
    # serves only what the gateway itself executed and never claims otherwise.
    return {
        "jsonrpc": "2.0",
        "result": {
            "content": [{"type": "text", "text": response.result or ""}]
        },
        "id": body.get("id"),
    }


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """Liveness probe: the gateway process is alive."""
    return {"status": "alive"}


@app.get("/readyz")
async def readyz() -> dict[str, str]:
    """Readiness probe: the gateway is ready to serve traffic."""
    return {"status": "ready"}
