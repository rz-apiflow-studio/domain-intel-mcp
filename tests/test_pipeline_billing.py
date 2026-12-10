"""End-to-end pipeline & PPE billing tests (6s timeout degradation, SSRF block, 0-charge on errors)."""

from __future__ import annotations

import asyncio

import pytest

from src.billing import BillingManager
from src.models import InspectOptions
from src.pipeline import inspect_domain
from src.rdap_intel import RdapClient


@pytest.mark.asyncio
async def test_pipeline_success_and_ppe_billing(monkeypatch: pytest.MonkeyPatch) -> None:
    charged: list[tuple[str, int]] = []

    async def fake_charge(*, event_name: str, count: int = 1) -> None:
        charged.append((event_name, count))

    billing = BillingManager(charge_fn=fake_charge)
    assert await billing.charge_actor_start() is False  # safe no-op by default

    async def fake_dns(*_args, **_kwargs):
        return {
            "dnsStatus": "ok",
            "dns": {
                "a": ["93.184.216.34"],
                "aaaa": [],
                "mx": [{"priority": 1, "host": "aspmx.l.google.com"}],
                "txtCount": 1,
                "ns": ["ns1.example.com"],
                "caa": ['0 issue "letsencrypt.org"'],
                "soa": None,
            },
            "emailAuth": {
                "spf": {"present": True, "valid": True, "includes": ["_spf.google.com"], "allQualifier": "-all"},
                "dmarc": {"present": True, "valid": True, "policy": "reject", "rua": ["mailto:sec@example.com"]},
                "dkim": {"dkimStatus": "found", "foundSelectors": ["google"], "probedCount": 15},
                "bimi": {"present": False},
                "mtaSts": {"present": True, "id": "2026"},
            },
        }

    async def fake_ssl(*_args, **_kwargs):
        return {"status": "ok", "issuer": "Let's Encrypt", "isExpired": False, "daysRemaining": 50, "tlsVersion": "TLSv1.3"}

    monkeypatch.setattr("src.pipeline.inspect_dns_and_email_auth", fake_dns)
    monkeypatch.setattr("src.pipeline.inspect_ssl_certificate", fake_ssl)

    rdap = RdapClient(bootstrap_map={})  # unsupported_tld graceful degradation
    res = await inspect_domain("example.de", options=InspectOptions(), billing=billing, rdap_client=rdap)

    assert res["status"] == "ok"
    assert res["esp"]["primary"] == "Google Workspace"
    assert res["rdap"]["rdapStatus"] == "unsupported_tld"
    assert res["emailDeliverabilityScore"] >= 90
    assert charged == [("domain-inspected", 1)]


@pytest.mark.asyncio
async def test_pipeline_ssrf_resolved_private_ip_blocked_and_zero_charge(monkeypatch: pytest.MonkeyPatch) -> None:
    charged: list[tuple[str, int]] = []

    async def fake_charge(*, event_name: str, count: int = 1) -> None:
        charged.append((event_name, count))

    ssl_called = False

    async def fake_dns(*_args, **_kwargs):
        return {
            "dnsStatus": "ok",
            "dns": {"a": ["169.254.169.254"], "aaaa": [], "mx": [], "txtCount": 0, "ns": [], "caa": [], "soa": None},
            "emailAuth": {},
        }

    async def fake_ssl(*_args, **_kwargs):
        nonlocal ssl_called
        ssl_called = True
        return {"status": "ok"}

    monkeypatch.setattr("src.pipeline.inspect_dns_and_email_auth", fake_dns)
    monkeypatch.setattr("src.pipeline.inspect_ssl_certificate", fake_ssl)

    res = await inspect_domain("rebind.evil.com", billing=BillingManager(charge_fn=fake_charge))
    assert res["status"] == "error"
    assert res["errorCode"] == "ssrf_blocked"
    assert ssl_called is False
    assert charged == []


@pytest.mark.asyncio
async def test_pipeline_invalid_domain_and_all_protocols_timeout_zero_charge(monkeypatch: pytest.MonkeyPatch) -> None:
    charged: list[tuple[str, int]] = []

    async def fake_charge(*, event_name: str, count: int = 1) -> None:
        charged.append((event_name, count))

    billing = BillingManager(charge_fn=fake_charge)

    # 1. Invalid domain -> 0 charge
    r_bad = await inspect_domain("localhost", billing=billing)
    assert r_bad["status"] == "error"
    assert charged == []

    # 2. All protocols timed out -> 0 charge
    async def fake_dns_timeout(*_args, **_kwargs):
        return {
            "dnsStatus": "timeout",
            "dns": {"a": [], "aaaa": [], "mx": [], "txtCount": 0, "ns": [], "caa": [], "soa": None},
            "emailAuth": {},
        }

    monkeypatch.setattr("src.pipeline.inspect_dns_and_email_auth", fake_dns_timeout)
    r_timeout = await inspect_domain(
        "unreachable.example",
        options=InspectOptions(include_rdap=False, include_ssl=True),
        billing=billing,
    )
    assert r_timeout["status"] == "error"
    assert r_timeout["errorCode"] == "all_protocols_failed"
    assert charged == []


@pytest.mark.asyncio
async def test_pipeline_hard_timeout_degrades_slow_ssl_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_dns(*_args, **_kwargs):
        return {
            "dnsStatus": "ok",
            "dns": {
                "a": ["93.184.216.34"],
                "aaaa": [],
                "mx": [{"priority": 10, "host": "mail.fast.com"}],
                "txtCount": 0,
                "ns": [],
                "caa": [],
                "soa": None,
            },
            "emailAuth": {
                "spf": {"present": False, "valid": False},
                "dmarc": {"present": False, "valid": False},
                "dkim": {"dkimStatus": "unknown", "foundSelectors": [], "probedCount": 15},
                "bimi": {"present": False},
                "mtaSts": {"present": False},
            },
        }

    async def very_slow_ssl(*_args, **_kwargs):
        await asyncio.sleep(10.0)
        return {"status": "ok"}

    monkeypatch.setattr("src.pipeline.inspect_dns_and_email_auth", fake_dns)
    monkeypatch.setattr("src.pipeline.inspect_ssl_certificate", very_slow_ssl)

    res = await inspect_domain(
        "fastdns-slowssl.com",
        options=InspectOptions(include_rdap=False, include_ssl=True, timeout_seconds=1.0),
    )
    assert res["status"] == "ok"
    assert res["ssl"]["status"] == "timeout"
    assert res["processingMs"] < 2000
