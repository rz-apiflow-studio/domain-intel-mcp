"""Shared constants, options, exceptions, and result builders."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Hard per-domain timeout cap (6 seconds)
MAX_DOMAIN_TIMEOUT_SECONDS = 6.0
DNS_SUB_TIMEOUT_SECONDS = 2.5
DKIM_SUB_TIMEOUT_SECONDS = 2.0
SSL_SUB_TIMEOUT_SECONDS = 2.5
RDAP_SUB_TIMEOUT_SECONDS = 3.0

# Top 15 mainstream DKIM selectors
TOP_15_DKIM_SELECTORS: tuple[str, ...] = (
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "default",
    "dkim",
    "mail",
    "smtp",
    "mandrill",
    "mailgun",
    "postmark",
    "sendgrid",
    "amazonses",
)


class DomainIntelError(Exception):
    """Base error with machine-readable code."""

    def __init__(self, message: str, code: str = "inspection_error") -> None:
        super().__init__(message)
        self.code = code


class InvalidDomainError(DomainIntelError):
    """Raised when the input is not a valid public domain name."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="invalid_domain")


class SSRFBlockedError(DomainIntelError):
    """Raised when a domain or resolved IP targets an internal/private/metadata network."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="ssrf_blocked")


@dataclass
class InspectOptions:
    """Per-domain inspection configuration."""

    include_rdap: bool = True
    include_ssl: bool = True
    include_dkim: bool = True
    dkim_selectors: list[str] = field(default_factory=list)
    timeout_seconds: float = MAX_DOMAIN_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        self.timeout_seconds = max(1.0, min(float(self.timeout_seconds), MAX_DOMAIN_TIMEOUT_SECONDS))
        cleaned: list[str] = []
        seen: set[str] = set()
        for sel in self.dkim_selectors or []:
            s = str(sel).strip().lower()
            if s and s not in seen and len(s) <= 63:
                seen.add(s)
                cleaned.append(s)
        self.dkim_selectors = cleaned

    def all_dkim_selectors(self) -> list[str]:
        """Return deduplicated list of Top-15 + custom DKIM selectors."""
        result = list(TOP_15_DKIM_SELECTORS)
        seen = set(result)
        for sel in self.dkim_selectors:
            if sel not in seen:
                seen.add(sel)
                result.append(sel)
        return result


def build_error_result(
    *,
    raw_input: str,
    domain: str,
    error_message: str,
    error_code: str,
    processing_ms: int,
) -> dict[str, Any]:
    """Build a standardized error output record (never charged in PPE)."""
    return {
        "input": raw_input,
        "domain": domain,
        "status": "error",
        "errorCode": error_code,
        "emailDeliverabilityScore": 0,
        "securityGrade": "F",
        "esp": {
            "primary": "Unknown",
            "providers": [],
            "evidence": [],
        },
        "dns": {},
        "emailAuth": {},
        "ssl": {"status": "skipped"},
        "rdap": {"rdapStatus": "skipped"},
        "issues": [error_message],
        "recommendations": [],
        "warnings": [],
        "processingMs": max(0, int(processing_ms)),
        "error": error_message,
    }
