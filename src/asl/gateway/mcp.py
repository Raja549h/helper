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


def _agent_identity(request: Request) -> str:
    """Resolve the calling agent's identity for this proxied call.

    The shortcut used to be a hard-coded id for every call, which made the
    audit log lie about who asked. Now: a well-formed ``X-ASL-Agent`` label
    is kept as the label; anything missing or malformed falls back to the
    documented default, so the audit row always carries a stable id and a
    hostile label can never smuggle control characters into it.
    """
    raw = (request.headers.get(_AGENT_HEADER) or "").strip()
    return raw if _AGENT_LABEL_RE.fullmatch(raw) else _AGENT_LABEL_DEFAULT

import os

from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from asl.dashboard.app import router as dashboard_router


class StrictLocalhostMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Host validation
        host = request.headers.get("host", "").split(":")[0]
        if host not in ("127.0.0.1", "localhost", "::1", "testserver"):
            print(f"Blocked by Host: {host}")
            return JSONResponse({"error": "Invalid Host"}, status_code=403)

        # Resolve client IP
        client_ip = request.client.host if request.client else ""
        if client_ip not in ("127.0.0.1", "::1", "testclient"):
            print(f"Blocked by IP: {client_ip}")
            return JSONResponse({"error": "External access denied"}, status_code=403)

        # Origin/Referer validation for CSRF
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = request.headers.get("origin")
            referer = request.headers.get("referer")
            if origin and not any(
                origin.startswith(f"http://{h}")
                for h in ("127.0.0.1", "localhost", "[::1]", "testserver")
            ):
                print(f"Blocked by Origin: {origin}")
                return JSONResponse({"error": "Invalid Origin"}, status_code=403)
            if referer and not any(
                referer.startswith(f"http://{h}")
                for h in ("127.0.0.1", "localhost", "[::1]", "testserver")
            ):
                print(f"Blocked by Referer: {referer}")
                return JSONResponse({"error": "Invalid Referer"}, status_code=403)

            # Check auth token for sensitive dashboard routes
            if request.url.path.startswith("/dashboard/api/") or request.url.path.startswith(
                "/dashboard/kill"
            ):
                token = request.headers.get("X-Operator-Token")
                expected = os.environ.get("ASL_OPERATOR_TOKEN")
                if expected and token != expected:
                    return JSONResponse({"error": "Unauthorized operator"}, status_code=401)

        response = await call_next(request)
        # CSP headers
        response.headers["Content-Security-Policy"] = (
            "default-src 'self' 'unsafe-inline'; img-src data:;"
        )
        return response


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

    agent_id = _agent_identity(request)

    # Construct ASL Request
    asl_request = ToolCallRequest(
        tool_name=tool_name,
        arguments=tool_args,
        agent_id=agent_id,
        task_description="MCP proxy tool call",
    )

    # Process through Gateway
    response = gateway.process_tool_call(asl_request)

    if not response.success:
        # Fail closed - route the denial through the OutputChannel so the
        # agent never receives a raw (potentially covert-channel-carrying)
        # error payload.
        canonical = gateway.sanitize_outbound(
            {
                "tool_name": response.tool_name,
                "success": False,
                "error": response.error or "Tool execution blocked by ASL Gateway",
            },
            run_id=f"run:{agent_id}",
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

    # In a real MCP proxy, we would forward the request to the ACTUAL MCP server here using httpx.
    # For Phase 1, we simulate success.
    return {
        "jsonrpc": "2.0",
        "result": {
            "content": [{"type": "text", "text": "Tool executed successfully via ASL proxy"}]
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
