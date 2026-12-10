"""Standby HTTP + MCP JSON-RPC 2.0 server powered by aiohttp."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from aiohttp import web

from . import __version__
from .billing import BillingManager
from .models import MAX_DOMAIN_TIMEOUT_SECONDS, InspectOptions
from .pipeline import inspect_domain

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2024-11-05"
DEFAULT_MAX_CONCURRENCY = 4
DEFAULT_CLIENT_MAX_SIZE = 2 * 1024 * 1024  # 2 MB JSON request limit
INSPECT_SEMAPHORE_KEY = web.AppKey("inspect_semaphore", asyncio.Semaphore)

MCP_TOOLS = [
    {
        "name": "inspect_domain",
        "description": (
            "Inspect a public domain's DNS (A/AAAA/MX/TXT/NS/CAA/SOA), email authentication "
            "(SPF, DMARC, Top-15 DKIM, BIMI, MTA-STS), ESP fingerprint, IP-pinned SSL/TLS certificate, "
            "and IANA RDAP registration data. Returns deliverability score (0-100) and security grade (A-F)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Public domain name to inspect (e.g., stripe.com).",
                },
                "includeRdap": {
                    "type": "boolean",
                    "default": True,
                    "description": "Query IANA RDAP registry metadata.",
                },
                "includeSsl": {
                    "type": "boolean",
                    "default": True,
                    "description": "Inspect port 443 SSL/TLS certificate via IP-pinned handshake.",
                },
                "includeDkim": {
                    "type": "boolean",
                    "default": True,
                    "description": "Probe Top-15 DKIM selectors concurrently.",
                },
                "dkimSelectors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional additional custom DKIM selectors to probe.",
                },
                "timeoutSeconds": {
                    "type": "number",
                    "default": MAX_DOMAIN_TIMEOUT_SECONDS,
                    "description": "Hard per-domain timeout in seconds (max 6).",
                },
            },
            "required": ["domain"],
        },
    }
]


def _parse_float_field(payload: dict[str, Any], key: str, default: float) -> float:
    val = payload.get(key, default)
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError(f"Field '{key}' must be a number, got boolean.")
    try:
        return float(val)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Field '{key}' must be a valid number, got {val!r}.") from exc


def _options_from_payload(payload: dict[str, Any]) -> InspectOptions:
    raw_selectors = payload.get("dkimSelectors") or []
    if not isinstance(raw_selectors, list):
        raise ValueError("Field 'dkimSelectors' must be an array of strings.")

    return InspectOptions(
        include_rdap=bool(payload.get("includeRdap", True)),
        include_ssl=bool(payload.get("includeSsl", True)),
        include_dkim=bool(payload.get("includeDkim", True)),
        dkim_selectors=[str(s) for s in raw_selectors],
        timeout_seconds=_parse_float_field(payload, "timeoutSeconds", MAX_DOMAIN_TIMEOUT_SECONDS),
    )


async def _execute_inspect_request(
    payload: dict[str, Any],
    billing: BillingManager | None,
    semaphore: asyncio.Semaphore,
) -> tuple[int, dict[str, Any]]:
    domain = payload.get("domain")
    if not domain or not isinstance(domain, str) or not domain.strip():
        return 400, {"error": "Provide a non-empty 'domain' string in the request payload."}

    try:
        options = _options_from_payload(payload)
    except ValueError as exc:
        return 400, {"error": str(exc)}

    async with semaphore:
        result = await inspect_domain(domain, options=options, billing=billing)

    status_code = 200 if result.get("status") == "ok" else 422
    return status_code, result


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def create_app(
    billing: BillingManager | None = None,
    *,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    client_max_size: int = DEFAULT_CLIENT_MAX_SIZE,
) -> web.Application:
    """Create the aiohttp Standby HTTP + MCP JSON-RPC web application."""
    app = web.Application(client_max_size=client_max_size)
    inspect_semaphore = asyncio.Semaphore(max(1, int(max_concurrency)))
    app[INSPECT_SEMAPHORE_KEY] = inspect_semaphore

    async def handle_root(request: web.Request) -> web.Response:
        if "x-apify-container-server-readiness-probe" in request.headers:
            return web.json_response({"status": "ready"}, status=200)
        return web.json_response(
            {
                "service": "domain-intel-mcp",
                "version": __version__,
                "endpoints": {
                    "health": "GET /health",
                    "inspect": "POST /inspect",
                    "mcp": "POST /mcp",
                },
            }
        )

    async def handle_health(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "status": "ok",
                "service": "domain-intel-mcp",
                "version": __version__,
            }
        )

    async def handle_inspect(request: web.Request) -> web.Response:
        try:
            payload = await request.json()
        except web.HTTPRequestEntityTooLarge:
            return web.json_response({"error": "Request payload too large."}, status=413)
        except Exception:
            return web.json_response({"error": "Invalid JSON request body."}, status=400)

        if not isinstance(payload, dict):
            return web.json_response({"error": "Request body must be a JSON object."}, status=400)

        status_code, result = await _execute_inspect_request(payload, billing, inspect_semaphore)
        return web.json_response(result, status=status_code)

    async def handle_mcp(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except web.HTTPRequestEntityTooLarge:
            return web.json_response(
                _jsonrpc_error(None, -32600, "Request payload too large."),
                status=413,
            )
        except Exception:
            return web.json_response(_jsonrpc_error(None, -32700, "Parse error: invalid JSON"), status=400)

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or "method" not in body:
            return web.json_response(
                _jsonrpc_error(
                    body.get("id") if isinstance(body, dict) else None,
                    -32600,
                    "Invalid JSON-RPC 2.0 request",
                ),
                status=400,
            )

        req_id = body.get("id")
        method = str(body.get("method"))
        params = body.get("params") or {}

        if method == "initialize":
            return web.json_response(
                _jsonrpc_result(
                    req_id,
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "serverInfo": {
                            "name": "domain-intel-mcp",
                            "version": __version__,
                        },
                        "capabilities": {
                            "tools": {"listChanged": False},
                        },
                    },
                )
            )

        if method == "notifications/initialized":
            return web.Response(status=202)

        if method == "ping":
            return web.json_response(_jsonrpc_result(req_id, {}))

        if method == "tools/list":
            return web.json_response(_jsonrpc_result(req_id, {"tools": MCP_TOOLS}))

        if method == "tools/call":
            if not isinstance(params, dict):
                return web.json_response(_jsonrpc_error(req_id, -32602, "Invalid params"), status=400)

            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if tool_name != "inspect_domain":
                return web.json_response(
                    _jsonrpc_error(req_id, -32601, f"Unknown tool '{tool_name}'"),
                    status=404,
                )
            if not isinstance(arguments, dict):
                return web.json_response(_jsonrpc_error(req_id, -32602, "Tool arguments must be an object"), status=400)

            status_code, result = await _execute_inspect_request(arguments, billing, inspect_semaphore)
            if status_code == 400:
                return web.json_response(
                    _jsonrpc_error(req_id, -32602, result.get("error", "Invalid params")),
                    status=400,
                )

            is_error = status_code >= 400 or result.get("status") == "error"
            return web.json_response(
                _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(result, ensure_ascii=False),
                            }
                        ],
                        "isError": is_error,
                    },
                )
            )

        return web.json_response(_jsonrpc_error(req_id, -32601, f"Method not found: {method}"), status=404)

    app.router.add_get("/", handle_root)
    app.router.add_get("/health", handle_health)
    app.router.add_post("/inspect", handle_inspect)
    app.router.add_post("/mcp", handle_mcp)
    return app


async def run_standby_server(port: int, billing: BillingManager | None = None) -> None:
    """Start the Standby HTTP/MCP server and run until cancelled."""
    app = create_app(billing=billing)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host="0.0.0.0", port=port)
    await site.start()
    logger.info("Standby HTTP/MCP server listening on 0.0.0.0:%d", port)
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
