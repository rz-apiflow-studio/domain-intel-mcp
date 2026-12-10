"""Tests for IANA RDAP bootstrap caching, RFC 7483 parsing, IP-pinned SSRF redirect defense, ccTLD degradation, and rate limiting."""

from __future__ import annotations

import socket
import time
from contextlib import asynccontextmanager

import httpx
import pytest

from src.models import SSRFBlockedError
from src.rdap_intel import RdapClient, parse_rdap_payload, resolve_and_pin_https_url, safe_https_get


def test_parse_rdap_payload() -> None:
    sample = {
        "status": ["client delete prohibited", "client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2025-08-14T07:01:31Z"},
            {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Cloudflare, Inc."]]],
            }
        ],
    }
    parsed = parse_rdap_payload(sample, tld="com", rdap_server="https://rdap.verisign.com/com/v1")
    assert parsed["rdapStatus"] == "ok"
    assert parsed["registrar"] == "Cloudflare, Inc."
    assert parsed["createdDate"] == "1995-08-14T04:00:00Z"
    assert parsed["expirationDate"] == "2027-08-13T04:00:00Z"
    assert "client transfer prohibited" in parsed["statuses"]


@pytest.mark.asyncio
async def test_rdap_unsupported_cctld_graceful_degradation() -> None:
    client = RdapClient(bootstrap_map={"com": "https://rdap.verisign.com/com/v1"})
    res = await client.lookup("example.de")
    assert res["rdapStatus"] == "unsupported_tld"
    assert res["tld"] == "de"


@pytest.mark.asyncio
async def test_rdap_rate_limited_429_and_per_host_throttling(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_safe_get(url, *, headers, timeout, max_redirects=3, max_bytes=5_000_000):
        return 429, b"", url

    monkeypatch.setattr("src.rdap_intel.safe_https_get", fake_safe_get)

    client = RdapClient(
        bootstrap_map={"com": "https://rdap.verisign.com/com/v1"},
        per_host_interval=0.12,
    )
    t0 = time.monotonic()
    r1 = await client.lookup("a.com")
    r2 = await client.lookup("b.com")
    elapsed = time.monotonic() - t0

    assert r1["rdapStatus"] == "rate_limited"
    assert r2["rdapStatus"] == "rate_limited"
    assert elapsed >= 0.11


@pytest.mark.asyncio
async def test_rdap_timeout_graceful(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_timeout(*_args, **_kwargs):
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr("src.rdap_intel.safe_https_get", fake_timeout)

    client = RdapClient(bootstrap_map={"com": "https://rdap.verisign.com/com/v1"}, per_host_interval=0.0)
    res = await client.lookup("slow.com")
    assert res["rdapStatus"] == "timeout"


@pytest.mark.asyncio
async def test_rdap_pins_public_ip_with_host_and_sni(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0 regression guard: RDAP requests connect directly to validated public IP with Host & SNI."""
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("src.rdap_intel.socket.getaddrinfo", fake_getaddrinfo)

    captured: dict = {}

    class FakeResp:
        status_code = 200
        headers = {}

        async def aiter_bytes(self, chunk_size: int = 32768):
            yield b'{"status":["active"]}'

    @asynccontextmanager
    async def fake_stream(self, method, url, headers=None, extensions=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["extensions"] = extensions
        yield FakeResp()

    monkeypatch.setattr("src.rdap_intel.httpx.AsyncClient.stream", fake_stream)

    status, body, _final = await safe_https_get(
        "https://rdap.verisign.com/com/v1/domain/example.com",
        headers={"Accept": "application/rdap+json"},
        timeout=2.0,
    )
    assert status == 200
    assert body == b'{"status":["active"]}'
    assert captured["url"] == "https://93.184.216.34/com/v1/domain/example.com"
    assert captured["headers"]["Host"] == "rdap.verisign.com"
    assert captured["extensions"] == {"sni_hostname": "rdap.verisign.com"}


@pytest.mark.asyncio
async def test_rdap_blocks_redirect_to_cloud_metadata_169_254(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0 regression guard: 302 redirect to 169.254.169.254 is blocked before connecting."""
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("src.rdap_intel.socket.getaddrinfo", fake_getaddrinfo)

    class FakeRedirectResp:
        status_code = 302
        headers = {"location": "https://169.254.169.254/latest/meta-data/"}

        async def aiter_bytes(self, chunk_size: int = 32768):
            yield b""

    @asynccontextmanager
    async def fake_stream(self, method, url, headers=None, extensions=None):
        yield FakeRedirectResp()

    monkeypatch.setattr("src.rdap_intel.httpx.AsyncClient.stream", fake_stream)

    client = RdapClient(bootstrap_map={"com": "https://rdap.evil.example"}, per_host_interval=0.0)
    res = await client.lookup("target.com")
    assert res["rdapStatus"] == "blocked_ssrf"
    assert "169.254.169.254" in (res.get("error") or "")


@pytest.mark.asyncio
async def test_rdap_blocks_http_downgrade_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0 regression guard: redirect downgrading https:// -> http:// is blocked."""
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("src.rdap_intel.socket.getaddrinfo", fake_getaddrinfo)

    class FakeHttpRedirect:
        status_code = 302
        headers = {"location": "http://rdap.verisign.com/com/v1/domain/example.com"}

        async def aiter_bytes(self, chunk_size: int = 32768):
            yield b""

    @asynccontextmanager
    async def fake_stream(self, method, url, headers=None, extensions=None):
        yield FakeHttpRedirect()

    monkeypatch.setattr("src.rdap_intel.httpx.AsyncClient.stream", fake_stream)

    with pytest.raises(SSRFBlockedError):
        await safe_https_get(
            "https://rdap.verisign.com/com/v1/domain/example.com",
            headers={},
            timeout=2.0,
        )


@pytest.mark.asyncio
async def test_rdap_blocks_excessive_redirects_over_3(monkeypatch: pytest.MonkeyPatch) -> None:
    """P0 regression guard: more than 3 redirects are rejected."""
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("src.rdap_intel.socket.getaddrinfo", fake_getaddrinfo)

    class FakeLoopRedirect:
        status_code = 302
        headers = {"location": "https://rdap.verisign.com/next"}

        async def aiter_bytes(self, chunk_size: int = 32768):
            yield b""

    @asynccontextmanager
    async def fake_stream(self, method, url, headers=None, extensions=None):
        yield FakeLoopRedirect()

    monkeypatch.setattr("src.rdap_intel.httpx.AsyncClient.stream", fake_stream)

    with pytest.raises(httpx.HTTPError, match="Exceeded maximum RDAP redirects"):
        await safe_https_get(
            "https://rdap.verisign.com/start",
            headers={},
            timeout=2.0,
            max_redirects=3,
        )


@pytest.mark.asyncio
async def test_resolve_and_pin_https_rejects_internal_hosts() -> None:
    with pytest.raises(SSRFBlockedError):
        await resolve_and_pin_https_url("https://metadata.google.internal/computeMetadata/v1/")
    with pytest.raises(SSRFBlockedError):
        await resolve_and_pin_https_url("http://rdap.verisign.com/com/v1/domain/a.com")
