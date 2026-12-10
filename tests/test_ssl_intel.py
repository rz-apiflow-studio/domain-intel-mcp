"""Tests for IP-pinned SSL/TLS certificate inspection and expiry detection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.ssl_intel import _sync_fetch_tls_cert, inspect_ssl_certificate, parse_der_certificate


def _generate_der_cert(cn: str, sans: list[str], days_from_now: int) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Let's Encrypt"),
            x509.NameAttribute(NameOID.COMMON_NAME, "R11"),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now + timedelta(days=days_from_now))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def test_parse_valid_ssl_certificate() -> None:
    der = _generate_der_cert("stripe.com", ["stripe.com", "www.stripe.com"], days_from_now=60)
    res = parse_der_certificate(der, tls_version="TLSv1.3", pinned_ip="93.184.216.34")
    assert res["status"] == "ok"
    assert res["issuer"] == "Let's Encrypt"
    assert res["subject"] == "stripe.com"
    assert "www.stripe.com" in res["sans"]
    assert res["isExpired"] is False
    assert 58 <= res["daysRemaining"] <= 60
    assert res["tlsVersion"] == "TLSv1.3"
    assert res["pinnedIp"] == "93.184.216.34"


def test_parse_expired_ssl_certificate() -> None:
    der = _generate_der_cert("expired.example.com", ["expired.example.com"], days_from_now=-5)
    res = parse_der_certificate(der, tls_version="TLSv1.2", pinned_ip="93.184.216.34")
    assert res["status"] == "ok"
    assert res["isExpired"] is True
    assert res["daysRemaining"] < 0


def test_ssl_refuses_private_ip_defense_in_depth() -> None:
    res = _sync_fetch_tls_cert("evil.com", "169.254.169.254", timeout=1.0)
    assert res["status"] == "blocked_ssrf"


@pytest.mark.asyncio
async def test_ssl_no_public_ip_graceful() -> None:
    res = await inspect_ssl_certificate("noip.example.com", [])
    assert res["status"] == "no_public_ip"
