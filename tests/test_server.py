"""Tests for Standby HTTP (/health, /inspect) and MCP JSON-RPC (/mcp) endpoints."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from aiohttp import web

from src.billing import BillingManager
from src.server import create_app


def _fake_ok_result(domain: str) -> dict:
    return {
        "input": domain,
        "domain": domain,
        "status": "ok",
        "emailDeliverabilityScore": 92,
        "securityGrade": "A",
        "esp": {"primary": "Google Workspace", "providers": ["Google Workspace"], "evidence": ["MX:aspmx.l.google.com"]},
        "dns": {"a": ["93.184.216.34"], "mx": [{"priority": 1, "host": "aspmx.l.google.com"}]},
        "emailAuth": {},
        "ssl": {"status": "ok"},
        "rdap": {"rdapStatus": "ok"},
        "issues": [],
        "recommendations": [],
        "warnings": [],
        "processingMs": 12,
        "error": None,
    }


@pytest.fixture
async def standby_server():
    events: list[tuple[str, int]] = []

    async def fake_charge(*, event_name: str, count: int = 1) -> None:
        events.append((event_name, count))

    app = create_app(billing=BillingManager(charge_fn=fake_charge))
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", events
    await runner.cleanup()


@pytest.mark.asyncio
async def test_standby_health_and_readiness(standby_server) -> None:
    base_url, _ = standby_server
    async with httpx.AsyncClient() as client:
        r_health = await client.get(f"{base_url}/health")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"

        r_ready = await client.get(
            f"{base_url}/",
            headers={"X-Apify-Container-Server-Readiness-Probe": ""},
        )
        assert r_ready.status_code == 200
        assert r_ready.json()["status"] == "ready"


@pytest.mark.asyncio
async def test_standby_inspect_ok_and_ssrf_and_400(standby_server, monkeypatch: pytest.MonkeyPatch) -> None:
    base_url, _ = standby_server

    async def fake_inspect(domain: str, *, options=None, billing=None):
        if "169.254" in domain or "localhost" in domain:
            return {
                "input": domain,
                "domain": "",
                "status": "error",
                "errorCode": "ssrf_blocked",
                "error": "Blocked SSRF attempt.",
            }
        return _fake_ok_result(domain)

    monkeypatch.setattr("src.server.inspect_domain", fake_inspect)

    async with httpx.AsyncClient() as client:
        r_ok = await client.post(f"{base_url}/inspect", json={"domain": "stripe.com"})
        assert r_ok.status_code == 200
        assert r_ok.json()["securityGrade"] == "A"

        r_ssrf = await client.post(f"{base_url}/inspect", json={"domain": "http://169.254.169.254/"})
        assert r_ssrf.status_code == 422

        r_bad_num = await client.post(
            f"{base_url}/inspect",
            json={"domain": "stripe.com", "timeoutSeconds": "not-a-number"},
        )
        assert r_bad_num.status_code == 400

        r_bad_bool = await client.post(
            f"{base_url}/inspect",
            json={"domain": "stripe.com", "timeoutSeconds": True},
        )
        assert r_bad_bool.status_code == 400


@pytest.mark.asyncio
async def test_standby_payload_too_large_returns_413() -> None:
    app = create_app(client_max_size=512)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    try:
        async with httpx.AsyncClient() as client:
            big_body = json.dumps({"domain": "a" * 1024})
            r1 = await client.post(
                f"http://127.0.0.1:{port}/inspect",
                content=big_body,
                headers={"Content-Type": "application/json"},
            )
            assert r1.status_code == 413

            r2 = await client.post(
                f"http://127.0.0.1:{port}/mcp",
                content=big_body,
                headers={"Content-Type": "application/json"},
            )
            assert r2.status_code == 413
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_standby_concurrency_semaphore_limits_to_4(monkeypatch: pytest.MonkeyPatch) -> None:
    active = 0
    peak = 0

    async def slow_inspect(domain: str, *, options=None, billing=None):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.08)
        active -= 1
        return _fake_ok_result(domain)

    monkeypatch.setattr("src.server.inspect_domain", slow_inspect)

    app = create_app(max_concurrency=4)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    try:
        async with httpx.AsyncClient() as client:
            resps = await asyncio.gather(
                *[client.post(f"http://127.0.0.1:{port}/inspect", json={"domain": f"d{i}.com"}) for i in range(8)]
            )
            assert all(r.status_code == 200 for r in resps)
            assert peak <= 4
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_mcp_full_jsonrpc_flow(standby_server, monkeypatch: pytest.MonkeyPatch) -> None:
    base_url, _ = standby_server
    monkeypatch.setattr("src.server.inspect_domain", lambda d, **kw: asyncio.sleep(0, result=_fake_ok_result(d)))

    async with httpx.AsyncClient() as client:
        r_init = await client.post(
            f"{base_url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert r_init.status_code == 200
        assert r_init.json()["result"]["serverInfo"]["name"] == "domain-intel-mcp"

        r_list = await client.post(
            f"{base_url}/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert r_list.status_code == 200
        assert any(t["name"] == "inspect_domain" for t in r_list.json()["result"]["tools"])

        r_call = await client.post(
            f"{base_url}/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "inspect_domain", "arguments": {"domain": "stripe.com"}},
            },
        )
        assert r_call.status_code == 200
        call_res = r_call.json()["result"]
        assert call_res["isError"] is False
        parsed = json.loads(call_res["content"][0]["text"])
        assert parsed["domain"] == "stripe.com"
        assert parsed["emailDeliverabilityScore"] == 92

        r_bad = await client.post(
            f"{base_url}/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "inspect_domain", "arguments": {"domain": "stripe.com", "timeoutSeconds": "abc"}},
            },
        )
        assert r_bad.status_code == 400
        assert r_bad.json()["error"]["code"] == -32602
