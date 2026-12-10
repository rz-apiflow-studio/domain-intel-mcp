"""Async DNS & Email-Auth (SPF, DMARC, BIMI, MTA-STS TXT, Top-15 DKIM) intelligence via dnspython."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from .models import DKIM_SUB_TIMEOUT_SECONDS, DNS_SUB_TIMEOUT_SECONDS

_SPF_LOOKUP_PREFIXES = ("include:", "a", "mx", "ptr", "exists:", "redirect=")


def _create_resolver(timeout: float) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.timeout = min(1.5, timeout)
    resolver.lifetime = timeout
    return resolver


async def _query_records(
    resolver: dns.asyncresolver.Resolver,
    qname: str,
    rdtype: str,
    timeout: float,
) -> tuple[list[Any], str | None]:
    """Query a single DNS RRset safely, returning (records, error_tag)."""
    try:
        answer = await asyncio.wait_for(resolver.resolve(qname, rdtype), timeout=timeout)
        return list(answer), None
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], "no_answer"
    except dns.resolver.NoNameservers:
        return [], "no_nameservers"
    except (dns.exception.Timeout, asyncio.TimeoutError):
        return [], "timeout"
    except Exception as exc:
        return [], f"error:{type(exc).__name__}"


def _extract_txt_strings(rdata_list: list[Any]) -> list[str]:
    results: list[str] = []
    for rdata in rdata_list:
        try:
            chunks = getattr(rdata, "strings", None)
            if chunks is not None:
                joined = b"".join(chunks).decode("utf-8", errors="replace")
            else:
                joined = rdata.to_text().strip('"')
            results.append(joined.strip())
        except Exception:
            results.append(str(rdata).strip('"'))
    return results


def parse_spf_records(txt_records: list[str]) -> dict[str, Any]:
    """Parse SPF record(s) and estimate RFC 7208 DNS lookup count."""
    spf_records = [t for t in txt_records if t.lower().startswith("v=spf1") and (len(t) == 6 or t[6].isspace())]

    if not spf_records:
        return {
            "present": False,
            "valid": False,
            "multipleRecords": False,
            "record": None,
            "includes": [],
            "allQualifier": None,
            "estimatedDnsLookups": 0,
            "exceedsLookupLimit": False,
            "issues": ["Missing SPF record (v=spf1)."],
        }

    issues: list[str] = []
    multiple = len(spf_records) > 1
    if multiple:
        issues.append(f"Multiple SPF records detected ({len(spf_records)}); RFC 7208 allows only one.")

    record = spf_records[0]
    tokens = record.split()[1:]  # skip v=spf1
    includes: list[str] = []
    lookup_count = 0
    all_qualifier: str | None = None

    for raw_tok in tokens:
        tok = raw_tok.strip()
        if not tok:
            continue
        lower = tok.lower()
        qualifier = "+"
        mech = lower
        if lower[0] in ("+", "-", "~", "?"):
            qualifier = lower[0]
            mech = lower[1:]

        if mech == "all":
            all_qualifier = f"{qualifier}all"
        elif mech.startswith("include:"):
            target = mech.split(":", 1)[1].strip()
            if target:
                includes.append(target)
            lookup_count += 1
        elif mech.startswith("redirect="):
            target = mech.split("=", 1)[1].strip()
            if target:
                includes.append(target)
            lookup_count += 1
        elif mech == "a" or mech.startswith("a:") or mech.startswith("a/"):
            lookup_count += 1
        elif mech == "mx" or mech.startswith("mx:") or mech.startswith("mx/"):
            lookup_count += 1
        elif mech == "ptr" or mech.startswith("ptr:"):
            lookup_count += 1
            issues.append("SPF uses deprecated 'ptr' mechanism (RFC 7208 recommends removing it).")
        elif mech.startswith("exists:"):
            lookup_count += 1

    exceeds_limit = lookup_count > 10
    if exceeds_limit:
        issues.append(f"SPF requires ~{lookup_count} DNS lookups (exceeds RFC 7208 limit of 10).")

    if all_qualifier == "+all":
        issues.append("SPF ends with '+all' (allows any IP to spoof this domain).")
    elif all_qualifier is None and not any(t.lower().startswith("redirect=") for t in tokens):
        issues.append("SPF record has no terminal 'all' mechanism or 'redirect=' modifier.")

    valid = (not multiple) and (not exceeds_limit) and (all_qualifier != "+all")

    return {
        "present": True,
        "valid": valid,
        "multipleRecords": multiple,
        "record": record,
        "includes": includes,
        "allQualifier": all_qualifier,
        "estimatedDnsLookups": lookup_count,
        "exceedsLookupLimit": exceeds_limit,
        "issues": issues,
    }


def parse_dmarc_records(txt_records: list[str]) -> dict[str, Any]:
    """Parse _dmarc.<domain> TXT record."""
    dmarc_records = [t for t in txt_records if t.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        return {
            "present": False,
            "valid": False,
            "record": None,
            "policy": None,
            "subdomainPolicy": None,
            "pct": None,
            "rua": [],
            "ruf": [],
            "adkim": None,
            "aspf": None,
            "issues": ["Missing DMARC record (_dmarc)."],
        }

    record = dmarc_records[0]
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    policy = (tags.get("p") or "").lower() or None
    sp = (tags.get("sp") or "").lower() or None
    adkim = (tags.get("adkim") or "").lower() or None
    aspf = (tags.get("aspf") or "").lower() or None

    pct: int | None = None
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
        except ValueError:
            pct = None

    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]

    issues: list[str] = []
    if policy not in ("none", "quarantine", "reject"):
        issues.append(f"Invalid or missing DMARC policy 'p={policy}'.")
    elif policy == "none":
        issues.append("DMARC policy is 'p=none' (monitoring only; does not block spoofing).")
    if not rua:
        issues.append("DMARC has no aggregate report address (rua=).")

    valid = policy in ("none", "quarantine", "reject")
    return {
        "present": True,
        "valid": valid,
        "record": record,
        "policy": policy,
        "subdomainPolicy": sp,
        "pct": pct,
        "rua": rua,
        "ruf": ruf,
        "adkim": adkim,
        "aspf": aspf,
        "issues": issues,
    }


def parse_bimi_records(txt_records: list[str]) -> dict[str, Any]:
    """Parse default._bimi.<domain> TXT record."""
    bimi_records = [t for t in txt_records if t.lower().startswith("v=bimi1")]
    if not bimi_records:
        return {"present": False, "record": None, "logoUrl": None, "authorityUrl": None}

    record = bimi_records[0]
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return {
        "present": True,
        "record": record,
        "logoUrl": tags.get("l") or None,
        "authorityUrl": tags.get("a") or None,
    }


def parse_mta_sts_records(txt_records: list[str]) -> dict[str, Any]:
    """Parse _mta-sts.<domain> TXT record (DNS-only, zero HTTP requests)."""
    sts_records = [t for t in txt_records if t.lower().startswith("v=stsv1")]
    if not sts_records:
        return {"present": False, "record": None, "id": None}

    record = sts_records[0]
    match = re.search(r"\bid=([^;\s]+)", record, re.IGNORECASE)
    return {
        "present": True,
        "record": record,
        "id": match.group(1) if match else None,
    }


_DKIM_B64_RE = re.compile(r"^[A-Za-z0-9+/=]+$")


def _is_active_dkim_record(txt: str) -> bool:
    """Return True if TXT is a valid DKIM record with a non-empty public key (RFC 6376 §3.6.1).

    Revoked DKIM keys publish an empty `p=` value (e.g. `v=DKIM1; p=`) and MUST NOT be counted as active.
    """
    tags: dict[str, str] = {}
    for part in txt.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    if "p" not in tags:
        return False

    # Strip any internal whitespace from base64 public key
    pub_key = "".join(tags["p"].split())
    if not pub_key:
        return False

    if "v" in tags and tags["v"].lower() != "dkim1":
        return False

    return bool(_DKIM_B64_RE.match(pub_key))


async def probe_dkim_selectors(
    domain: str,
    selectors: list[str],
    *,
    timeout: float = DKIM_SUB_TIMEOUT_SECONDS,
    resolver: dns.asyncresolver.Resolver | None = None,
) -> dict[str, Any]:
    """Concurrently probe DKIM selectors; returns dkimStatus='unknown' if none match."""
    res = resolver or _create_resolver(timeout)

    async def check_one(selector: str) -> str | None:
        qname = f"{selector}._domainkey.{domain}"
        rdatas, _err = await _query_records(res, qname, "TXT", timeout)
        if not rdatas:
            return None
        txts = _extract_txt_strings(rdatas)
        for txt in txts:
            if _is_active_dkim_record(txt):
                return selector
        return None

    results = await asyncio.gather(*(check_one(s) for s in selectors), return_exceptions=True)
    found = [r for r in results if isinstance(r, str)]

    return {
        "dkimStatus": "found" if found else "unknown",
        "foundSelectors": found,
        "probedCount": len(selectors),
        "note": (
            f"Detected {len(found)} active DKIM selector(s)."
            if found
            else "No match among probed selectors; domain may still use custom DKIM selectors."
        ),
    }


async def inspect_dns_and_email_auth(
    domain: str,
    *,
    include_dkim: bool = True,
    dkim_selectors: list[str] | None = None,
    timeout: float = DNS_SUB_TIMEOUT_SECONDS,
    resolver: dns.asyncresolver.Resolver | None = None,
) -> dict[str, Any]:
    """Query A, AAAA, MX, TXT, NS, CAA, SOA, DMARC, BIMI, MTA-STS, and optional DKIM concurrently."""
    res = resolver or _create_resolver(timeout)

    tasks = {
        "A": _query_records(res, domain, "A", timeout),
        "AAAA": _query_records(res, domain, "AAAA", timeout),
        "MX": _query_records(res, domain, "MX", timeout),
        "TXT": _query_records(res, domain, "TXT", timeout),
        "NS": _query_records(res, domain, "NS", timeout),
        "CAA": _query_records(res, domain, "CAA", timeout),
        "SOA": _query_records(res, domain, "SOA", timeout),
        "DMARC": _query_records(res, f"_dmarc.{domain}", "TXT", timeout),
        "BIMI": _query_records(res, f"default._bimi.{domain}", "TXT", timeout),
        "MTA_STS": _query_records(res, f"_mta-sts.{domain}", "TXT", timeout),
    }

    keys = list(tasks.keys())
    raw_results = await asyncio.gather(*tasks.values(), return_exceptions=True)
    resolved: dict[str, tuple[list[Any], str | None]] = {}
    for k, val in zip(keys, raw_results):
        if isinstance(val, Exception):
            resolved[k] = ([], f"error:{type(val).__name__}")
        else:
            resolved[k] = val

    a_records = sorted({r.to_text().strip() for r in resolved["A"][0]})
    aaaa_records = sorted({r.to_text().strip() for r in resolved["AAAA"][0]})

    mx_records: list[dict[str, Any]] = []
    for r in resolved["MX"][0]:
        try:
            mx_records.append(
                {
                    "priority": int(r.preference),
                    "host": str(r.exchange).rstrip(".").lower(),
                }
            )
        except Exception:
            pass
    mx_records.sort(key=lambda x: (x["priority"], x["host"]))

    txt_records = _extract_txt_strings(resolved["TXT"][0])
    ns_records = sorted({r.to_text().rstrip(".").lower() for r in resolved["NS"][0]})
    caa_records = [r.to_text().strip() for r in resolved["CAA"][0]]

    soa_record: dict[str, Any] | None = None
    if resolved["SOA"][0]:
        soa = resolved["SOA"][0][0]
        try:
            soa_record = {
                "mname": str(soa.mname).rstrip(".").lower(),
                "rname": str(soa.rname).rstrip(".").lower(),
                "serial": int(soa.serial),
                "refresh": int(soa.refresh),
                "retry": int(soa.retry),
                "expire": int(soa.expire),
                "minimum": int(soa.minimum),
            }
        except Exception:
            soa_record = {"raw": soa.to_text()}

    spf = parse_spf_records(txt_records)
    dmarc = parse_dmarc_records(_extract_txt_strings(resolved["DMARC"][0]))
    bimi = parse_bimi_records(_extract_txt_strings(resolved["BIMI"][0]))
    mta_sts = parse_mta_sts_records(_extract_txt_strings(resolved["MTA_STS"][0]))

    if include_dkim and dkim_selectors:
        dkim = await probe_dkim_selectors(
            domain,
            dkim_selectors,
            timeout=min(DKIM_SUB_TIMEOUT_SECONDS, timeout),
            resolver=res,
        )
    else:
        dkim = {
            "dkimStatus": "skipped",
            "foundSelectors": [],
            "probedCount": 0,
            "note": "DKIM probing disabled.",
        }

    # Detect whether core DNS completely failed (all key queries timed out / errored)
    core_errors = [resolved[k][1] for k in ("A", "AAAA", "MX", "NS", "TXT")]
    has_any_dns = bool(a_records or aaaa_records or mx_records or ns_records or txt_records or soa_record)
    all_timed_out = all(e == "timeout" for e in core_errors)
    nxdomain = resolved["A"][1] == "nxdomain" and resolved["MX"][1] == "nxdomain" and not has_any_dns

    return {
        "dnsStatus": "ok" if has_any_dns else ("nxdomain" if nxdomain else ("timeout" if all_timed_out else "empty")),
        "dns": {
            "a": a_records,
            "aaaa": aaaa_records,
            "mx": mx_records,
            "txtCount": len(txt_records),
            "ns": ns_records,
            "caa": caa_records,
            "soa": soa_record,
        },
        "emailAuth": {
            "spf": spf,
            "dmarc": dmarc,
            "dkim": dkim,
            "bimi": bimi,
            "mtaSts": mta_sts,
        },
    }
