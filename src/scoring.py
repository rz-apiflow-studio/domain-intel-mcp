"""Deliverability scoring (0-100), security grading (A-F), and actionable recommendations."""

from __future__ import annotations

from typing import Any


def evaluate_domain_health(
    *,
    dns_data: dict[str, Any],
    email_auth: dict[str, Any],
    ssl_data: dict[str, Any],
) -> dict[str, Any]:
    """Compute emailDeliverabilityScore (0-100), securityGrade (A-F), issues, and recommendations."""
    score = 0
    issues: list[str] = []
    recommendations: list[str] = []

    mx_records = dns_data.get("mx") or []
    caa_records = dns_data.get("caa") or []
    spf = email_auth.get("spf") or {}
    dmarc = email_auth.get("dmarc") or {}
    dkim = email_auth.get("dkim") or {}
    bimi = email_auth.get("bimi") or {}
    mta_sts = email_auth.get("mtaSts") or {}

    # 1. MX records (20 pts)
    if mx_records:
        score += 20
    else:
        issues.append("No MX records found; domain cannot receive email.")
        recommendations.append("Configure MX records if this domain is used for email communication.")

    # 2. SPF (25 pts)
    if spf.get("present"):
        if spf.get("valid"):
            score += 25
            if spf.get("allQualifier") == "?all":
                score -= 5
                issues.append("SPF uses neutral '?all' qualifier.")
                recommendations.append("Tighten SPF qualifier from '?all' to '~all' or '-all'.")
        else:
            score += 10 if spf.get("allQualifier") != "+all" else 0
            issues.extend(spf.get("issues") or ["SPF configuration has syntax or lookup-limit errors."])
            if spf.get("exceedsLookupLimit"):
                recommendations.append("Flatten or consolidate SPF includes to stay within the 10 DNS lookup limit.")
            if spf.get("multipleRecords"):
                recommendations.append("Merge multiple v=spf1 TXT records into a single SPF record.")
            if spf.get("allQualifier") == "+all":
                recommendations.append("Replace '+all' with '~all' or '-all' immediately to prevent spoofing.")
    else:
        issues.append("Missing SPF record (v=spf1).")
        recommendations.append("Publish an SPF TXT record authorizing your legitimate sending mail servers.")

    # 3. DMARC (30 pts)
    if dmarc.get("present") and dmarc.get("valid"):
        policy = dmarc.get("policy")
        if policy == "reject":
            score += 30
        elif policy == "quarantine":
            score += 25
            recommendations.append("Consider upgrading DMARC policy from 'p=quarantine' to 'p=reject' for maximum protection.")
        else:  # none
            score += 15
            issues.append("DMARC policy is set to 'p=none' (monitoring only).")
            recommendations.append("Gradually enforce DMARC by moving from 'p=none' to 'p=quarantine' or 'p=reject'.")
        if not (dmarc.get("rua") or []):
            recommendations.append("Add a 'rua=mailto:...' tag to your DMARC record to receive aggregate reports.")
    else:
        issues.append("Missing valid DMARC record (_dmarc).")
        recommendations.append("Publish a _dmarc TXT record (start with 'v=DMARC1; p=none; rua=mailto:...') and progress to enforcement.")

    # 4. DKIM (15 pts)
    dkim_status = dkim.get("dkimStatus")
    if dkim_status == "found":
        score += 15
    elif dkim_status == "unknown":
        # Neutral partial credit since custom selectors may exist outside Top 15
        score += 8
        recommendations.append("Verify DKIM signing is enabled (no match among Top-15 selectors; custom selector may be in use).")

    # 5. MTA-STS & BIMI (5 pts each)
    if mta_sts.get("present"):
        score += 5
    else:
        recommendations.append("Publish an _mta-sts TXT record to enforce TLS encryption for inbound mail.")

    if bimi.get("present"):
        score += 5

    deliverability_score = max(0, min(100, int(score)))

    # Security grade combines email deliverability + SSL/TLS health + CAA
    sec_points = float(deliverability_score)
    ssl_status = ssl_data.get("status")
    if ssl_status == "ok":
        if ssl_data.get("isExpired"):
            sec_points -= 30
            issues.append("SSL/TLS certificate is EXPIRED.")
            recommendations.append("Renew the expired SSL/TLS certificate immediately.")
        else:
            days_left = ssl_data.get("daysRemaining")
            if isinstance(days_left, int) and days_left <= 14:
                sec_points -= 10
                issues.append(f"SSL/TLS certificate expires in {days_left} day(s).")
                recommendations.append("Renew the SSL/TLS certificate before expiration.")
            tls_ver = str(ssl_data.get("tlsVersion") or "")
            if tls_ver in ("TLSv1", "TLSv1.1"):
                sec_points -= 15
                issues.append(f"Deprecated TLS protocol negotiated ({tls_ver}).")
                recommendations.append("Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.")
    elif ssl_status in ("ssl_error", "connection_refused"):
        sec_points -= 10

    if caa_records:
        sec_points = min(100.0, sec_points + 5.0)
    else:
        recommendations.append("Add DNS CAA records to restrict which Certificate Authorities can issue certificates.")

    sec_points = max(0.0, min(100.0, sec_points))
    if sec_points >= 90:
        grade = "A"
    elif sec_points >= 75:
        grade = "B"
    elif sec_points >= 60:
        grade = "C"
    elif sec_points >= 45:
        grade = "D"
    else:
        grade = "F"

    # Deduplicate issues & recommendations preserving order
    dedup_issues = list(dict.fromkeys(issues))
    dedup_recs = list(dict.fromkeys(recommendations))

    return {
        "emailDeliverabilityScore": deliverability_score,
        "securityGrade": grade,
        "issues": dedup_issues,
        "recommendations": dedup_recs,
    }
