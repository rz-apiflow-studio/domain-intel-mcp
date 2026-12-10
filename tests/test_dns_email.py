"""Tests for DNS, SPF, DMARC, BIMI, MTA-STS TXT, Top-15 DKIM probing, and ESP fingerprinting."""

from __future__ import annotations

import dns.resolver
import pytest

from src.dns_intel import (
    inspect_dns_and_email_auth,
    parse_bimi_records,
    parse_dmarc_records,
    parse_mta_sts_records,
    parse_spf_records,
)
from src.esp_fingerprint import fingerprint_esp
from src.models import TOP_15_DKIM_SELECTORS


class FakeRdata:
    def __init__(self, text: str, *, preference: int = 10, exchange: str = "", strings: list[bytes] | None = None):
        self._text = text
        self.preference = preference
        self.exchange = exchange
        if strings is not None:
            self.strings = strings

    def to_text(self) -> str:
        return self._text


class FakeAsyncResolver:
    def __init__(self, records: dict[tuple[str, str], list[FakeRdata]]):
        self._records = records

    async def resolve(self, qname: str, rdtype: str):
        key = (qname.lower(), rdtype.upper())
        if key in self._records:
            return self._records[key]
        raise dns.resolver.NoAnswer()


def test_spf_valid_and_lookup_counting() -> None:
    spf = parse_spf_records(["v=spf1 include:_spf.google.com include:sendgrid.net a mx -all"])
    assert spf["present"] is True
    assert spf["valid"] is True
    assert spf["allQualifier"] == "-all"
    assert spf["estimatedDnsLookups"] == 4
    assert spf["exceedsLookupLimit"] is False
    assert "_spf.google.com" in spf["includes"]


def test_spf_exceeds_10_lookups_and_duplicate_and_plus_all() -> None:
    many_includes = "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(11)) + " ~all"
    spf_over = parse_spf_records([many_includes])
    assert spf_over["exceedsLookupLimit"] is True
    assert spf_over["valid"] is False

    spf_dup = parse_spf_records(["v=spf1 include:_spf.google.com -all", "v=spf1 mx -all"])
    assert spf_dup["multipleRecords"] is True
    assert spf_dup["valid"] is False

    spf_open = parse_spf_records(["v=spf1 +all"])
    assert spf_open["allQualifier"] == "+all"
    assert spf_open["valid"] is False


def test_dmarc_bimi_and_mta_sts_parsing() -> None:
    dmarc = parse_dmarc_records(["v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.com; adkim=s"])
    assert dmarc["present"] is True
    assert dmarc["valid"] is True
    assert dmarc["policy"] == "reject"
    assert dmarc["subdomainPolicy"] == "quarantine"
    assert dmarc["pct"] == 100
    assert dmarc["rua"] == ["mailto:dmarc@example.com"]

    bimi = parse_bimi_records(["v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"])
    assert bimi["present"] is True
    assert bimi["logoUrl"] == "https://example.com/logo.svg"

    sts = parse_mta_sts_records(["v=STSv1; id=20261210T000000"])
    assert sts["present"] is True
    assert sts["id"] == "20261210T000000"


@pytest.mark.asyncio
async def test_full_dns_email_and_dkim_hit() -> None:
    resolver = FakeAsyncResolver(
        {
            ("acme.com", "A"): [FakeRdata("93.184.216.34")],
            ("acme.com", "MX"): [FakeRdata("1 aspmx.l.google.com.", preference=1, exchange="aspmx.l.google.com.")],
            ("acme.com", "TXT"): [FakeRdata("", strings=[b"v=spf1 include:_spf.google.com -all"])],
            ("acme.com", "NS"): [FakeRdata("ns1.cloudflare.com.")],
            ("acme.com", "CAA"): [FakeRdata('0 issue "letsencrypt.org"')],
            ("_dmarc.acme.com", "TXT"): [FakeRdata("", strings=[b"v=DMARC1; p=reject; rua=mailto:sec@acme.com"])],
            ("_mta-sts.acme.com", "TXT"): [FakeRdata("", strings=[b"v=STSv1; id=20260101"])],
            ("google._domainkey.acme.com", "TXT"): [FakeRdata("", strings=[b"v=DKIM1; k=rsa; p=MIGfMA0GCSq"])],
        }
    )

    res = await inspect_dns_and_email_auth(
        "acme.com",
        include_dkim=True,
        dkim_selectors=list(TOP_15_DKIM_SELECTORS),
        resolver=resolver,
    )
    assert res["dnsStatus"] == "ok"
    assert res["dns"]["a"] == ["93.184.216.34"]
    assert res["emailAuth"]["dkim"]["dkimStatus"] == "found"
    assert res["emailAuth"]["dkim"]["foundSelectors"] == ["google"]
    assert res["emailAuth"]["dkim"]["probedCount"] == 15


@pytest.mark.asyncio
async def test_dkim_no_match_returns_unknown_never_false_negative() -> None:
    resolver = FakeAsyncResolver(
        {
            ("customdkim.com", "A"): [FakeRdata("93.184.216.34")],
            ("customdkim.com", "MX"): [FakeRdata("10 mail.customdkim.com.", preference=10, exchange="mail.customdkim.com.")],
        }
    )
    res = await inspect_dns_and_email_auth(
        "customdkim.com",
        include_dkim=True,
        dkim_selectors=list(TOP_15_DKIM_SELECTORS),
        resolver=resolver,
    )
    assert res["emailAuth"]["dkim"]["dkimStatus"] == "unknown"
    assert res["emailAuth"]["dkim"]["foundSelectors"] == []


@pytest.mark.asyncio
async def test_dkim_revoked_empty_p_is_ignored() -> None:
    """RFC 6376 §3.6.1: revoked DKIM records with empty `p=` must NOT count as active DKIM."""
    records = {
        ("example.com", "A"): [FakeRdata("93.184.216.34")],
        ("google._domainkey.example.com", "TXT"): [FakeRdata("", strings=[b"v=DKIM1; p="])],
        ("selector1._domainkey.example.com", "TXT"): [FakeRdata("", strings=[b"v=DKIM1; k=rsa; p=   "])],
        ("default._domainkey.example.com", "TXT"): [FakeRdata("", strings=[b"v=DKIM1;"])],
    }
    res = await inspect_dns_and_email_auth(
        "example.com",
        include_dkim=True,
        dkim_selectors=list(TOP_15_DKIM_SELECTORS),
        resolver=FakeAsyncResolver(records),
    )
    assert res["emailAuth"]["dkim"]["dkimStatus"] == "unknown"
    assert res["emailAuth"]["dkim"]["foundSelectors"] == []


@pytest.mark.parametrize(
    "mx_host,spf_inc,dkim_sel,expected_primary",
    [
        ("aspmx.l.google.com", ["_spf.google.com"], ["google"], "Google Workspace"),
        ("contoso-com.mail.protection.outlook.com", ["spf.protection.outlook.com"], ["selector1"], "Microsoft 365"),
        ("mx.zoho.com", ["zoho.com"], [], "Zoho Mail"),
        ("mail.protonmail.ch", ["_spf.protonmail.ch"], [], "Proton Mail"),
        ("in1-smtp.messagingengine.com", ["spf.messagingengine.com"], [], "Fastmail"),
        ("mxa-001234.gslb.pphosted.com", ["pphosted.com"], [], "Proofpoint"),
        ("us-smtp-inbound-1.mimecast.com", ["_netblocks.mimecast.com"], [], "Mimecast"),
        ("d123.a.ess.barracudanetworks.com", [], [], "Barracuda"),
        ("route1.mx.cloudflare.net", ["_spf.mx.cloudflare.net"], [], "Cloudflare Email Routing"),
        ("mail.myownserver.org", [], [], "Custom/Self-hosted"),
    ],
)
def test_esp_fingerprinting(mx_host: str, spf_inc: list[str], dkim_sel: list[str], expected_primary: str) -> None:
    esp = fingerprint_esp(
        [{"priority": 10, "host": mx_host}],
        {"includes": spf_inc},
        {"foundSelectors": dkim_sel},
    )
    assert esp["primary"] == expected_primary
    assert len(esp["evidence"]) >= 1


def test_esp_transactional_detection() -> None:
    esp = fingerprint_esp(
        [{"priority": 1, "host": "aspmx.l.google.com"}],
        {"includes": ["_spf.google.com", "amazonses.com", "sendgrid.net", "mailgun.org", "spf.mtasv.net"]},
        {"foundSelectors": ["google", "k1"]},
    )
    assert esp["primary"] == "Google Workspace"
    for sender in ("Amazon SES", "SendGrid", "Mailgun", "Postmark", "Mailchimp"):
        assert sender in esp["transactionalSenders"]
