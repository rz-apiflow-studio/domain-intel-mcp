"""End-to-end single-domain inspection pipeline with 6s hard cap, SSRF defense, and graceful degradation."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import dns.asyncresolver

from .billing import BillingManager
from .dns_intel import inspect_dns_and_email_auth
from .esp_fingerprint import fingerprint_esp
from .models import (
    DNS_SUB_TIMEOUT_SECONDS,
    RDAP_SUB_TIMEOUT_SECONDS,
    SSL_SUB_TIMEOUT_SECONDS,
    DomainIntelError,
    InspectOptions,
    build_error_result,
)
from .rdap_intel import RdapClient, default_rdap_client
from .scoring import evaluate_domain_health
from .security import normalize_and_validate_domain, validate_public_ips
from .ssl_intel import inspect_ssl_certificate


async def _run_inspection_core(
    raw_domain: str,
    domain: str,
    options: InspectOptions,
    start_ts: float,
    rdap_client: RdapClient,
    dns_resolver: dns.asyncresolver.Resolver | None,
) -> dict[str, Any]:
    deadline = start_ts + options.timeout_seconds
    warnings: list[str] = []

    def remaining(default_cap: float) -> float:
        rem = deadline - time.perf_counter()
        return max(0.2, min(default_cap, rem))

    # 1. Protocol-native DNS + Email-Auth (A/AAAA/MX/TXT/NS/CAA/SOA/DMARC/BIMI/MTA-STS/DKIM)
    dns_timeout = remaining(DNS_SUB_TIMEOUT_SECONDS)
    selectors = options.all_dkim_selectors() if options.include_dkim else []
    try:
        dns_bundle = await asyncio.wait_for(
            inspect_dns_and_email_auth(
                domain,
                include_dkim=options.include_dkim,
                dkim_selectors=selectors,
                timeout=dns_timeout,
                resolver=dns_resolver,
            ),
            timeout=dns_timeout + 0.3,
        )
    except asyncio.TimeoutError:
        dns_bundle = {
            "dnsStatus": "timeout",
            "dns": {"a": [], "aaaa": [], "mx": [], "txtCount": 0, "ns": [], "caa": [], "soa": None},
            "emailAuth": {},
        }
        warnings.append("DNS resolution timed out; degraded gracefully.")

    dns_status = dns_bundle.get("dnsStatus", "empty")
    dns_data = dns_bundle.get("dns") or {}
    email_auth = dns_bundle.get("emailAuth") or {}

    # 2. Strict SSRF IP check on ALL resolved A/AAAA records before ANY socket/TLS connection
    resolved_ips = list(dns_data.get("a") or []) + list(dns_data.get("aaaa") or [])
    public_ips = validate_public_ips(resolved_ips, context=f"domain '{domain}'")

    # 3. Concurrently run IP-pinned SSL/TLS handshake & IANA RDAP within remaining time budget
    ssl_coro = None
    rdap_coro = None

    if options.include_ssl:
        if public_ips and (deadline - time.perf_counter()) > 0.25:
            ssl_coro = inspect_ssl_certificate(domain, public_ips, timeout=remaining(SSL_SUB_TIMEOUT_SECONDS))
        elif not public_ips:
            ssl_result: dict[str, Any] = {"status": "no_public_ip"}
        else:
            ssl_result = {"status": "timeout", "error": "Skipped SSL due to remaining per-domain time budget."}
            warnings.append("SSL inspection skipped due to per-domain time budget.")
    else:
        ssl_result = {"status": "skipped"}

    if options.include_rdap:
        if (deadline - time.perf_counter()) > 0.25:
            rdap_coro = rdap_client.lookup(domain, timeout=remaining(RDAP_SUB_TIMEOUT_SECONDS))
        else:
            rdap_result: dict[str, Any] = {"rdapStatus": "timeout"}
            warnings.append("RDAP lookup skipped due to per-domain time budget.")
    else:
        rdap_result = {"rdapStatus": "skipped"}

    pending = []
    if ssl_coro is not None:
        pending.append(("ssl", ssl_coro))
    if rdap_coro is not None:
        pending.append(("rdap", rdap_coro))

    if pending:
        sub_budget = max(0.2, deadline - time.perf_counter())
        gathered = await asyncio.gather(
            *(asyncio.wait_for(c, timeout=sub_budget) for _, c in pending),
            return_exceptions=True,
        )
        for (tag, _), outcome in zip(pending, gathered):
            if tag == "ssl":
                if isinstance(outcome, asyncio.TimeoutError):
                    ssl_result = {"status": "timeout", "error": "SSL handshake exceeded time budget."}
                    warnings.append("SSL handshake timed out; degraded gracefully.")
                elif isinstance(outcome, Exception):
                    ssl_result = {"status": "error", "error": str(outcome)}
                    warnings.append(f"SSL inspection failed: {outcome}")
                else:
                    ssl_result = outcome
            elif tag == "rdap":
                if isinstance(outcome, asyncio.TimeoutError):
                    rdap_result = {"rdapStatus": "timeout"}
                    warnings.append("RDAP lookup timed out; degraded gracefully.")
                elif isinstance(outcome, Exception):
                    rdap_result = {"rdapStatus": "error", "error": str(outcome)}
                    warnings.append(f"RDAP lookup failed: {outcome}")
                else:
                    rdap_result = outcome

    # 4. If ALL protocols failed / timed out / NXDOMAIN with zero useful signals -> error + 0 charge
    dns_ok = dns_status == "ok"
    ssl_ok = ssl_result.get("status") == "ok"
    rdap_ok = rdap_result.get("rdapStatus") == "ok"

    if not dns_ok and not ssl_ok and not rdap_ok:
        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
        reason = (
            f"Domain '{domain}' does not exist (NXDOMAIN)."
            if dns_status == "nxdomain"
            else f"All protocol checks failed or timed out for '{domain}' (dns={dns_status}, ssl={ssl_result.get('status')}, rdap={rdap_result.get('rdapStatus')})."
        )
        return build_error_result(
            raw_input=raw_domain,
            domain=domain,
            error_message=reason,
            error_code="nxdomain" if dns_status == "nxdomain" else "all_protocols_failed",
            processing_ms=elapsed_ms,
        )

    if rdap_result.get("rdapStatus") == "unsupported_tld":
        warnings.append(f"RDAP not supported by IANA bootstrap for TLD '.{rdap_result.get('tld')}'; degraded gracefully.")

    # 5. ESP Fingerprinting & Deliverability / Security Scoring
    esp = fingerprint_esp(
        dns_data.get("mx") or [],
        email_auth.get("spf") or {},
        email_auth.get("dkim") or {},
    )
    health = evaluate_domain_health(
        dns_data=dns_data,
        email_auth=email_auth,
        ssl_data=ssl_result,
    )

    elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
    return {
        "input": raw_domain,
        "domain": domain,
        "status": "ok",
        "emailDeliverabilityScore": health["emailDeliverabilityScore"],
        "securityGrade": health["securityGrade"],
        "esp": esp,
        "dns": dns_data,
        "emailAuth": email_auth,
        "ssl": ssl_result,
        "rdap": rdap_result,
        "issues": health["issues"],
        "recommendations": health["recommendations"],
        "warnings": warnings,
        "processingMs": max(0, elapsed_ms),
        "error": None,
    }


async def inspect_domain(
    raw_domain: str,
    *,
    options: InspectOptions | None = None,
    billing: BillingManager | None = None,
    rdap_client: RdapClient | None = None,
    dns_resolver: dns.asyncresolver.Resolver | None = None,
) -> dict[str, Any]:
    """Inspect a single public domain with hard 6s timeout, SSRF defense, and PPE billing."""
    opts = options or InspectOptions()
    start_ts = time.perf_counter()
    raw_str = "" if raw_domain is None else str(raw_domain)

    try:
        domain = normalize_and_validate_domain(raw_str)
    except DomainIntelError as exc:
        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
        return build_error_result(
            raw_input=raw_str,
            domain="",
            error_message=str(exc),
            error_code=exc.code,
            processing_ms=elapsed_ms,
        )

    try:
        result = await asyncio.wait_for(
            _run_inspection_core(
                raw_str,
                domain,
                opts,
                start_ts,
                rdap_client or default_rdap_client,
                dns_resolver,
            ),
            timeout=opts.timeout_seconds + 0.15,
        )
    except DomainIntelError as exc:
        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
        return build_error_result(
            raw_input=raw_str,
            domain=domain,
            error_message=str(exc),
            error_code=exc.code,
            processing_ms=elapsed_ms,
        )
    except asyncio.TimeoutError:
        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
        return build_error_result(
            raw_input=raw_str,
            domain=domain,
            error_message=f"Domain inspection exceeded hard timeout of {opts.timeout_seconds:.1f}s.",
            error_code="timeout",
            processing_ms=elapsed_ms,
        )
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
        return build_error_result(
            raw_input=raw_str,
            domain=domain,
            error_message=f"Unexpected error: {exc}",
            error_code="unexpected_error",
            processing_ms=elapsed_ms,
        )

    if billing is not None:
        await billing.charge_for_result(result)
    return result
