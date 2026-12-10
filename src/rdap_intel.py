"""IANA RDAP Bootstrap lookup with local caching, per-host rate limiting, IP-pinned SSRF-safe HTTPS redirects, and graceful ccTLD fallback."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from .models import RDAP_SUB_TIMEOUT_SECONDS, SSRFBlockedError
from .security import is_forbidden_ip, validate_public_ips

IANA_RDAP_DNS_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_CACHE_TTL_SECONDS = 86_400  # 24 hours
PER_HOST_MIN_INTERVAL_SECONDS = 0.25
MAX_RDAP_REDIRECTS = 3
MAX_RDAP_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB hard cap for bootstrap/RDAP JSON

_BLOCKED_RDAP_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "instance-data",
}
_BLOCKED_RDAP_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain", ".arpa", ".home.arpa")


@dataclass
class _PinnedHttpsTarget:
    url: str
    hostname: str
    port: int
    pinned_ip: str
    host_header: str
    pinned_url: str


async def resolve_and_pin_https_url(url: str) -> _PinnedHttpsTarget:
    """Strictly validate an HTTPS RDAP URL against SSRF and pin it to a validated public IP."""
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        raise SSRFBlockedError(f"Blocked non-HTTPS RDAP URL scheme '{scheme or 'empty'}'.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError("RDAP URL is missing a hostname.")

    if hostname in _BLOCKED_RDAP_HOSTS or hostname.endswith(_BLOCKED_RDAP_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal/reserved RDAP host '{hostname}'.")

    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid RDAP port: {exc}") from exc

    # Direct IP literal check
    try:
        literal_ip = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if is_forbidden_ip(str(literal_ip)):
            raise SSRFBlockedError(f"Blocked non-public RDAP IP '{literal_ip}'.")
        pinned_ip = str(literal_ip)
    else:
        try:
            addr_infos = await asyncio.to_thread(
                socket.getaddrinfo,
                hostname,
                port,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise SSRFBlockedError(f"Failed to resolve RDAP host '{hostname}': {exc}") from exc

        raw_ips = [info[4][0] for info in addr_infos if info and len(info) >= 5 and info[4]]
        if not raw_ips:
            raise SSRFBlockedError(f"RDAP host '{hostname}' resolved to no IP addresses.")
        public_ips = validate_public_ips(raw_ips, context=f"RDAP host '{hostname}'")
        pinned_ip = public_ips[0]

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if isinstance(ip_obj, ipaddress.IPv6Address) else pinned_ip
    netloc = ip_host if port == 443 else f"{ip_host}:{port}"
    host_header = hostname if port == 443 else f"{hostname}:{port}"
    pinned_url = urlunparse(("https", netloc, parsed.path or "/", parsed.params, parsed.query, ""))

    return _PinnedHttpsTarget(
        url=url.strip(),
        hostname=hostname,
        port=port,
        pinned_ip=pinned_ip,
        host_header=host_header,
        pinned_url=pinned_url,
    )


async def safe_https_get(
    url: str,
    *,
    headers: dict[str, str],
    timeout: float,
    max_redirects: int = MAX_RDAP_REDIRECTS,
    max_bytes: int = MAX_RDAP_RESPONSE_BYTES,
) -> tuple[int, bytes, str]:
    """Perform an IP-pinned HTTPS GET with manual SSRF-validated redirects (max 3 hops) and size cap."""
    current_url = url.strip()
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        for hop in range(max_redirects + 1):
            target = await resolve_and_pin_https_url(current_url)
            req_headers = dict(headers)
            req_headers["Host"] = target.host_header

            async with client.stream(
                "GET",
                target.pinned_url,
                headers=req_headers,
                extensions={"sni_hostname": target.hostname},
            ) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location")
                    if not location:
                        raise httpx.HTTPError(f"Redirect ({resp.status_code}) missing Location header.")
                    if hop >= max_redirects:
                        raise httpx.HTTPError(f"Exceeded maximum RDAP redirects ({max_redirects}).")
                    current_url = urljoin(target.url, location)
                    continue

                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes(chunk_size=32768):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise httpx.HTTPError(f"RDAP response exceeded {max_bytes} byte safety limit.")
                    chunks.append(chunk)

                return resp.status_code, b"".join(chunks), target.url

    raise httpx.HTTPError(f"Exceeded maximum RDAP redirects ({max_redirects}).")


class RdapClient:
    """Protocol-native IANA RDAP client with cached bootstrap map and per-host throttling."""

    def __init__(
        self,
        *,
        bootstrap_map: dict[str, str] | None = None,
        per_host_interval: float = PER_HOST_MIN_INTERVAL_SECONDS,
    ) -> None:
        self._bootstrap_map: dict[str, str] = dict(bootstrap_map) if bootstrap_map is not None else {}
        self._bootstrap_loaded: bool = bootstrap_map is not None
        self._bootstrap_loaded_at: float = time.monotonic() if bootstrap_map is not None else 0.0
        self._bootstrap_lock = asyncio.Lock()
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._host_last_call: dict[str, float] = {}
        self._per_host_interval = max(0.0, float(per_host_interval))

    async def _ensure_bootstrap(self, timeout: float) -> dict[str, str]:
        now = time.monotonic()
        if self._bootstrap_loaded and (now - self._bootstrap_loaded_at) < BOOTSTRAP_CACHE_TTL_SECONDS:
            return self._bootstrap_map

        async with self._bootstrap_lock:
            now = time.monotonic()
            if self._bootstrap_loaded and (now - self._bootstrap_loaded_at) < BOOTSTRAP_CACHE_TTL_SECONDS:
                return self._bootstrap_map

            status_code, body, _final_url = await safe_https_get(
                IANA_RDAP_DNS_BOOTSTRAP_URL,
                headers={"Accept": "application/json", "User-Agent": "AutoStudio-DomainIntelMCP/1.0"},
                timeout=timeout,
            )
            if status_code >= 400:
                raise httpx.HTTPError(f"IANA RDAP bootstrap returned HTTP {status_code}")

            import json

            data = json.loads(body.decode("utf-8"))

            mapping: dict[str, str] = {}
            for entry in data.get("services") or []:
                if not isinstance(entry, list) or len(entry) < 2:
                    continue
                tlds, urls = entry[0], entry[1]
                https_urls = [u.rstrip("/") for u in urls if isinstance(u, str) and u.lower().startswith("https://")]
                if not https_urls:
                    continue
                base_url = https_urls[0]
                for tld in tlds:
                    if isinstance(tld, str) and tld.strip():
                        mapping[tld.strip().lower().lstrip(".")] = base_url

            self._bootstrap_map = mapping
            self._bootstrap_loaded = True
            self._bootstrap_loaded_at = time.monotonic()
            return self._bootstrap_map

    async def _throttle_host(self, host: str) -> None:
        if self._per_host_interval <= 0:
            return
        lock = self._host_locks.setdefault(host, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            last = self._host_last_call.get(host, 0.0)
            wait_for = self._per_host_interval - (now - last)
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            self._host_last_call[host] = time.monotonic()

    async def lookup(self, domain: str, *, timeout: float = RDAP_SUB_TIMEOUT_SECONDS) -> dict[str, Any]:
        """Query the authoritative RDAP server for `domain`, gracefully degrading on unsupported TLDs."""
        tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
        if not tld:
            return {"rdapStatus": "unsupported_tld", "tld": tld}

        try:
            bootstrap = await self._ensure_bootstrap(timeout=min(2.0, timeout))
        except Exception as exc:
            return {
                "rdapStatus": "bootstrap_error",
                "tld": tld,
                "error": f"Failed to load IANA RDAP bootstrap: {exc}",
            }

        base_url = bootstrap.get(tld)
        if not base_url:
            return {
                "rdapStatus": "unsupported_tld",
                "tld": tld,
                "note": f"TLD '.{tld}' is not currently listed in the IANA RDAP DNS bootstrap registry.",
            }

        parsed = urlparse(base_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            return {"rdapStatus": "error", "tld": tld, "error": "Invalid RDAP service URL."}

        await self._throttle_host(parsed.hostname.lower())
        query_url = f"{base_url}/domain/{domain}"

        try:
            status_code, body, _final_url = await safe_https_get(
                query_url,
                headers={
                    "Accept": "application/rdap+json, application/json",
                    "User-Agent": "AutoStudio-DomainIntelMCP/1.0",
                },
                timeout=timeout,
            )
        except SSRFBlockedError as exc:
            return {"rdapStatus": "blocked_ssrf", "tld": tld, "rdapServer": base_url, "error": str(exc)}
        except httpx.TimeoutException:
            return {"rdapStatus": "timeout", "tld": tld, "rdapServer": base_url}
        except httpx.HTTPError as exc:
            return {"rdapStatus": "error", "tld": tld, "rdapServer": base_url, "error": str(exc)}

        if status_code == 404:
            return {"rdapStatus": "not_found", "tld": tld, "rdapServer": base_url}
        if status_code == 429:
            return {"rdapStatus": "rate_limited", "tld": tld, "rdapServer": base_url}
        if status_code >= 400:
            return {
                "rdapStatus": "error",
                "tld": tld,
                "rdapServer": base_url,
                "error": f"RDAP HTTP {status_code}",
            }

        try:
            import json

            payload = json.loads(body.decode("utf-8"))
        except Exception as exc:
            return {"rdapStatus": "error", "tld": tld, "rdapServer": base_url, "error": f"Invalid RDAP JSON: {exc}"}

        return parse_rdap_payload(payload, tld=tld, rdap_server=base_url)


def _extract_registrar(entities: list[Any]) -> str | None:
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" not in roles:
            continue
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                    val = str(prop[3]).strip()
                    if val:
                        return val
        handle = ent.get("handle")
        if handle:
            return str(handle)
    return None


def parse_rdap_payload(payload: dict[str, Any], *, tld: str, rdap_server: str) -> dict[str, Any]:
    """Extract normalized registrar, lifecycle dates, and EPP status codes from RFC 7483 RDAP JSON."""
    created_date: str | None = None
    updated_date: str | None = None
    expiration_date: str | None = None

    for ev in payload.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        date_val = ev.get("eventDate")
        if not date_val:
            continue
        if action == "registration" and not created_date:
            created_date = str(date_val)
        elif action in ("last changed", "last update of rdap database") and not updated_date:
            updated_date = str(date_val)
        elif action == "expiration" and not expiration_date:
            expiration_date = str(date_val)

    statuses = [str(s) for s in (payload.get("status") or []) if isinstance(s, str)]
    registrar = _extract_registrar(payload.get("entities") or [])

    return {
        "rdapStatus": "ok",
        "tld": tld,
        "rdapServer": rdap_server,
        "registrar": registrar,
        "createdDate": created_date,
        "updatedDate": updated_date,
        "expirationDate": expiration_date,
        "statuses": statuses,
    }


# Shared process-level RDAP client instance so bootstrap cache & per-host rate limits persist across requests
default_rdap_client = RdapClient()
