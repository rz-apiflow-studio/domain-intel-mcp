"""Domain normalization (IDNA Punycode) and strict SSRF protection."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from .models import InvalidDomainError, SSRFBlockedError

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_CLOUD_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_BLOCKED_EXACT_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "instance-data",
}
_BLOCKED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".localdomain",
    ".arpa",
    ".home.arpa",
    ".lan",
    ".corp",
)
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_forbidden_ip(ip_str: str) -> bool:
    """Return True if the IP belongs to any non-public, private, loopback, CGNAT, or metadata range."""
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if is_forbidden_ip(str(ip.ipv4_mapped)):
            return True

    if ip in _CLOUD_METADATA_IPS:
        return True

    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return True

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_ips(ips: list[str], *, context: str = "domain") -> list[str]:
    """Ensure every resolved IP is strictly public; raise SSRFBlockedError if ANY IP is forbidden."""
    validated: list[str] = []
    for ip_str in ips:
        clean = ip_str.strip()
        if not clean:
            continue
        if is_forbidden_ip(clean):
            raise SSRFBlockedError(
                f"Blocked SSRF attempt: {context} resolved to non-public IP '{clean}'."
            )
        if clean not in validated:
            validated.append(clean)
    return validated


def normalize_and_validate_domain(raw: str) -> str:
    """Clean a user-provided domain/URL/email into a validated ASCII Punycode public domain."""
    if not raw or not isinstance(raw, str):
        raise InvalidDomainError("Domain must be a non-empty string.")

    text = raw.strip()
    if not text:
        raise InvalidDomainError("Domain must be a non-empty string.")

    # Reject explicit non-http(s) dangerous schemes
    if "://" in text:
        parsed = urlparse(text)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise SSRFBlockedError(f"Blocked URL scheme '{scheme}': provide a public domain name.")
        host = parsed.hostname or ""
    else:
        # Handle email address input like "user@example.com"
        if "@" in text and "/" not in text:
            text = text.rsplit("@", 1)[-1]
        # Strip path/query/fragment if present without scheme
        parsed = urlparse(f"https://{text}")
        host = parsed.hostname or ""

    host = host.strip().lower().rstrip(".")
    if not host:
        raise InvalidDomainError(f"Could not extract a valid hostname from '{raw}'.")

    # Reject raw IP literals (both private and public — only domain names are accepted)
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if is_forbidden_ip(str(ip_obj)):
            raise SSRFBlockedError(f"Blocked private/internal IP literal: '{ip_obj}'.")
        raise InvalidDomainError(f"Raw IP addresses ('{ip_obj}') are not supported; provide a public domain name.")

    # Block internal/reserved hostnames before IDNA conversion
    if host in _BLOCKED_EXACT_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal/reserved hostname: '{host}'.")

    # Convert IDN (Unicode) domain to ASCII Punycode
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise InvalidDomainError(f"Invalid internationalized domain '{raw}': {exc}") from exc

    if ascii_host in _BLOCKED_EXACT_HOSTS or ascii_host.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal/reserved hostname: '{ascii_host}'.")

    if len(ascii_host) > 253 or "." not in ascii_host:
        raise InvalidDomainError(f"Invalid public domain name: '{raw}'.")

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise InvalidDomainError(f"Domain '{raw}' must include a valid TLD.")

    for label in labels:
        if not _LABEL_RE.match(label):
            raise InvalidDomainError(f"Invalid DNS label '{label}' in domain '{raw}'.")

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        raise InvalidDomainError(f"Invalid TLD '{tld}' in domain '{raw}'.")

    return ascii_host
