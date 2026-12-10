"""IP-pinned SSL/TLS certificate inspection using Python stdlib ssl/socket + cryptography."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.x509.oid import NameOID

from .models import SSL_SUB_TIMEOUT_SECONDS
from .security import is_forbidden_ip


def _extract_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    if attrs:
        return str(attrs[0].value)
    return None


def parse_der_certificate(
    der_bytes: bytes,
    *,
    tls_version: str | None = None,
    pinned_ip: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Parse a DER-encoded X.509 certificate into structured metadata."""
    cert = x509.load_der_x509_certificate(der_bytes)
    ref_now = now or datetime.now(timezone.utc)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    delta_days = int((not_after - ref_now).total_seconds() // 86400)
    is_expired = not_after < ref_now

    issuer_org = _extract_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME)
    issuer_cn = _extract_name_attr(cert.issuer, NameOID.COMMON_NAME)
    subject_cn = _extract_name_attr(cert.subject, NameOID.COMMON_NAME)

    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(v) for v in san_ext.value.get_values_for_type(x509.DNSName)][:50]
    except x509.ExtensionNotFound:
        sans = []

    return {
        "status": "ok",
        "issuer": issuer_org or issuer_cn or cert.issuer.rfc4514_string(),
        "issuerCommonName": issuer_cn,
        "subject": subject_cn or cert.subject.rfc4514_string(),
        "sans": sans,
        "sanCount": len(sans),
        "notBefore": not_before.isoformat(),
        "notAfter": not_after.isoformat(),
        "daysRemaining": delta_days,
        "isExpired": is_expired,
        "tlsVersion": tls_version,
        "pinnedIp": pinned_ip,
    }


def _sync_fetch_tls_cert(domain: str, pinned_ip: str, timeout: float) -> dict[str, Any]:
    """Connect directly to a validated public IP literal on port 443 with SNI."""
    if is_forbidden_ip(pinned_ip):
        return {"status": "blocked_ssrf", "error": f"Refused TLS handshake to non-public IP '{pinned_ip}'."}

    ip_obj = ipaddress.ip_address(pinned_ip)
    family = socket.AF_INET6 if isinstance(ip_obj, ipaddress.IPv6Address) else socket.AF_INET

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Intentionally disable verification so expired/self-signed certs can still be inspected and flagged
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    raw_sock = socket.socket(family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)
    try:
        addr = (pinned_ip, 443, 0, 0) if family == socket.AF_INET6 else (pinned_ip, 443)
        raw_sock.connect(addr)
        with ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
            tls_sock.settimeout(timeout)
            der_bytes = tls_sock.getpeercert(binary_form=True)
            tls_version = tls_sock.version()
            if not der_bytes:
                return {"status": "error", "error": "Peer did not present a TLS certificate.", "pinnedIp": pinned_ip}
            return parse_der_certificate(der_bytes, tls_version=tls_version, pinned_ip=pinned_ip)
    finally:
        try:
            raw_sock.close()
        except OSError:
            pass


async def inspect_ssl_certificate(
    domain: str,
    public_ips: list[str],
    *,
    timeout: float = SSL_SUB_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Perform IP-pinned TLS certificate inspection against the first validated public IP."""
    if not public_ips:
        return {
            "status": "no_public_ip",
            "error": "No public A/AAAA record available for TLS handshake.",
        }

    pinned_ip = public_ips[0]
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_sync_fetch_tls_cert, domain, pinned_ip, timeout),
            timeout=timeout + 0.25,
        )
    except asyncio.TimeoutError:
        return {"status": "timeout", "error": f"TLS handshake timed out after {timeout:.1f}s.", "pinnedIp": pinned_ip}
    except (socket.timeout, TimeoutError):
        return {"status": "timeout", "error": f"TLS socket timed out after {timeout:.1f}s.", "pinnedIp": pinned_ip}
    except ConnectionRefusedError:
        return {"status": "connection_refused", "error": "Port 443 connection refused.", "pinnedIp": pinned_ip}
    except ssl.SSLError as exc:
        return {"status": "ssl_error", "error": f"TLS handshake failed: {exc}", "pinnedIp": pinned_ip}
    except OSError as exc:
        return {"status": "network_error", "error": f"Network error during TLS handshake: {exc}", "pinnedIp": pinned_ip}
    except Exception as exc:
        return {"status": "error", "error": f"Certificate inspection failed: {exc}", "pinnedIp": pinned_ip}
