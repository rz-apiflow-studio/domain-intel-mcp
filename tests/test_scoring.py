"""Tests for email deliverability scoring (0-100) and security grading (A-F)."""

from __future__ import annotations

from src.scoring import evaluate_domain_health


def test_scoring_perfect_domain_grade_a() -> None:
    res = evaluate_domain_health(
        dns_data={"mx": [{"priority": 1, "host": "aspmx.l.google.com"}], "caa": ['0 issue "letsencrypt.org"']},
        email_auth={
            "spf": {"present": True, "valid": True, "allQualifier": "-all"},
            "dmarc": {"present": True, "valid": True, "policy": "reject", "rua": ["mailto:d@e.com"]},
            "dkim": {"dkimStatus": "found", "foundSelectors": ["google"]},
            "mtaSts": {"present": True},
            "bimi": {"present": True},
        },
        ssl_data={"status": "ok", "isExpired": False, "daysRemaining": 60, "tlsVersion": "TLSv1.3"},
    )
    assert res["emailDeliverabilityScore"] == 100
    assert res["securityGrade"] == "A"
    assert res["issues"] == []


def test_scoring_expired_ssl_penalizes_security_grade() -> None:
    res = evaluate_domain_health(
        dns_data={"mx": [{"priority": 1, "host": "aspmx.l.google.com"}], "caa": []},
        email_auth={
            "spf": {"present": True, "valid": True, "allQualifier": "~all"},
            "dmarc": {"present": True, "valid": True, "policy": "quarantine", "rua": ["mailto:d@e.com"]},
            "dkim": {"dkimStatus": "found", "foundSelectors": ["google"]},
            "mtaSts": {"present": False},
            "bimi": {"present": False},
        },
        ssl_data={"status": "ok", "isExpired": True, "daysRemaining": -10, "tlsVersion": "TLSv1.3"},
    )
    assert res["emailDeliverabilityScore"] == 85
    assert res["securityGrade"] in ("C", "D")
    assert any("EXPIRED" in i for i in res["issues"])


def test_scoring_unprotected_domain_grade_f() -> None:
    res = evaluate_domain_health(
        dns_data={"mx": [], "caa": []},
        email_auth={
            "spf": {"present": False, "valid": False},
            "dmarc": {"present": False, "valid": False},
            "dkim": {"dkimStatus": "unknown"},
            "mtaSts": {"present": False},
            "bimi": {"present": False},
        },
        ssl_data={"status": "no_public_ip"},
    )
    assert res["emailDeliverabilityScore"] <= 10
    assert res["securityGrade"] == "F"
    assert len(res["issues"]) >= 3
