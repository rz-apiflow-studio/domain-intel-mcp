"""Security tests: domain normalization, IDNA Punycode, and strict SSRF protection."""

from __future__ import annotations

import pytest

from src.models import InvalidDomainError, SSRFBlockedError
from src.security import is_forbidden_ip, normalize_and_validate_domain, validate_public_ips


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Stripe.COM", "stripe.com"),
        ("https://www.GitHub.com:443/orgs/apify?x=1", "www.github.com"),
        ("sales@Example.org", "example.org"),
        ("sub.domain.co.uk.", "sub.domain.co.uk"),
        ("münchen.de", "xn--mnchen-3ya.de"),
    ],
)
def test_domain_normalization_and_punycode(raw: str, expected: str) -> None:
    assert normalize_and_validate_domain(raw) == expected


@pytest.mark.parametrize(
    "blocked",
    [
        "localhost",
        "api.localhost",
        "printer.local",
        "metadata.google.internal",
        "service.internal",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379",
    ],
)
def test_ssrf_blocks_internal_hosts_and_private_ips(blocked: str) -> None:
    with pytest.raises(SSRFBlockedError):
        normalize_and_validate_domain(blocked)


@pytest.mark.parametrize("bad", ["", "   ", "8.8.8.8", "notadomain", "-bad.com", "a..b.com", "foo.123"])
def test_invalid_domains_rejected(bad: str) -> None:
    with pytest.raises(InvalidDomainError):
        normalize_and_validate_domain(bad)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.5.5",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.10.1",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "fe80::1",
    ],
)
def test_is_forbidden_ip_blocks_all_non_public(ip: str) -> None:
    assert is_forbidden_ip(ip) is True


def test_validate_public_ips_rejects_mixed_list() -> None:
    assert validate_public_ips(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]) == [
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ]
    with pytest.raises(SSRFBlockedError):
        validate_public_ips(["93.184.216.34", "169.254.169.254"])
