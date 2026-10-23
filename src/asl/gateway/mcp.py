import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Request

from asl.gateway.core import Gateway
from asl.models import ToolCallRequest

logger = logging.getLogger(__name__)

# Basic FastAPI app serving as the MCP proxy
app = FastAPI(title="ASL MCP Proxy", version="0.1.0")

# Global gateway instance for the proxy
gateway = Gateway()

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

    # Construct ASL Request
    asl_request = ToolCallRequest(
        tool_name=tool_name,
        arguments=tool_args,
        agent_id="mcp-agent",  # Hardcoded for now, could be extracted from headers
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
            run_id=f"run:{'mcp-agent'}",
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
