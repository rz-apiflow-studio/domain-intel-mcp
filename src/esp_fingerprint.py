"""Email Service Provider (ESP) & Security Gateway fingerprinting from MX, SPF, and DKIM signals."""

from __future__ import annotations

from typing import Any

# (provider_name, category, mx_substrings, spf_substrings, dkim_selectors)
_ESP_RULES: list[tuple[str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
    (
        "Google Workspace",
        "mailbox",
        ("aspmx.l.google.com", "googlemail.com", "smtp.google.com", ".google.com"),
        ("_spf.google.com",),
        ("google",),
    ),
    (
        "Microsoft 365",
        "mailbox",
        (".mail.protection.outlook.com", ".olc.protection.outlook.com", "outlook.com"),
        ("spf.protection.outlook.com",),
        ("selector1", "selector2"),
    ),
    (
        "Zoho Mail",
        "mailbox",
        ("mx.zoho.com", "mx2.zoho.com", "mx.zoho.eu", "mx.zoho.in", "zoho.com"),
        ("zoho.com", "zoho.eu", "zoho.in"),
        (),
    ),
    (
        "Proton Mail",
        "mailbox",
        ("mail.protonmail.ch", "mailsec.protonmail.ch", "protonmail.ch"),
        ("_spf.protonmail.ch",),
        (),
    ),
    (
        "Fastmail",
        "mailbox",
        ("in1-smtp.messagingengine.com", "in2-smtp.messagingengine.com", "messagingengine.com"),
        ("spf.messagingengine.com",),
        (),
    ),
    (
        "Cloudflare Email Routing",
        "mailbox",
        (".mx.cloudflare.net",),
        ("_spf.mx.cloudflare.net",),
        (),
    ),
    (
        "Apple iCloud+",
        "mailbox",
        ("mx01.mail.icloud.com", "mx02.mail.icloud.com", ".mail.icloud.com"),
        ("icloud.com",),
        (),
    ),
    (
        "Rackspace Email",
        "mailbox",
        ("emailsrvr.com",),
        ("emailsrvr.com",),
        (),
    ),
    (
        "Proofpoint",
        "gateway",
        ("pphosted.com", "ppe-hosted.com", "proofpoint.com"),
        ("pphosted.com", "ppe-hosted.com"),
        (),
    ),
    (
        "Mimecast",
        "gateway",
        ("mimecast.com", "mimecast-offshore.com"),
        ("mimecast.com", "_netblocks.mimecast.com"),
        (),
    ),
    (
        "Barracuda",
        "gateway",
        ("barracudanetworks.com", "ess.barracudanetworks.com"),
        ("barracudanetworks.com",),
        (),
    ),
    (
        "Amazon SES",
        "transactional",
        ("inbound-smtp.", "amazonses.com"),
        ("amazonses.com",),
        ("amazonses",),
    ),
    (
        "SendGrid",
        "transactional",
        ("mx.sendgrid.net",),
        ("sendgrid.net",),
        ("sendgrid", "s1", "s2"),
    ),
    (
        "Mailgun",
        "transactional",
        ("mxa.mailgun.org", "mxb.mailgun.org", "mailgun.org"),
        ("mailgun.org",),
        ("mailgun",),
    ),
    (
        "Postmark",
        "transactional",
        ("inbound.postmarkapp.com",),
        ("spf.mtasv.net", "postmarkapp.com"),
        ("postmark",),
    ),
    (
        "Mailchimp",
        "transactional",
        (),
        ("servers.mcsv.net", "mandrillapp.com"),
        ("k1", "mandrill"),
    ),
    (
        "HubSpot",
        "transactional",
        (),
        ("hubspotemail.net",),
        (),
    ),
    (
        "Zendesk",
        "transactional",
        (),
        ("mail.zendesk.com",),
        (),
    ),
]


def fingerprint_esp(
    mx_records: list[dict[str, Any]],
    spf_data: dict[str, Any],
    dkim_data: dict[str, Any],
) -> dict[str, Any]:
    """Identify primary mailbox ESP, security gateways, and transactional email senders."""
    mx_hosts = [str(m.get("host") or "").lower() for m in mx_records if m.get("host")]
    spf_includes = [str(inc).lower() for inc in (spf_data.get("includes") or [])]
    dkim_selectors = [str(sel).lower() for sel in (dkim_data.get("foundSelectors") or [])]

    mailbox_providers: list[str] = []
    gateways: list[str] = []
    transactional: list[str] = []
    evidence: list[str] = []

    for name, category, mx_pats, spf_pats, dkim_pats in _ESP_RULES:
        matched_signals: list[str] = []

        for host in mx_hosts:
            if any(pat in host for pat in mx_pats):
                matched_signals.append(f"MX:{host}")
                break

        for inc in spf_includes:
            if any(pat in inc for pat in spf_pats):
                matched_signals.append(f"SPF:{inc}")
                break

        for sel in dkim_selectors:
            if sel in dkim_pats:
                matched_signals.append(f"DKIM:{sel}")
                break

        if matched_signals:
            evidence.append(f"{name} ({', '.join(matched_signals)})")
            if category == "mailbox" and name not in mailbox_providers:
                mailbox_providers.append(name)
            elif category == "gateway" and name not in gateways:
                gateways.append(name)
            elif category == "transactional" and name not in transactional:
                transactional.append(name)

    all_providers = mailbox_providers + gateways + transactional

    if mailbox_providers:
        primary = mailbox_providers[0]
    elif gateways:
        primary = gateways[0]
    elif transactional:
        primary = transactional[0]
    elif mx_hosts:
        primary = "Custom/Self-hosted"
        all_providers = ["Custom/Self-hosted"]
        evidence.append(f"Custom MX: {mx_hosts[0]}")
    else:
        primary = "None"

    return {
        "primary": primary,
        "providers": all_providers,
        "securityGateways": gateways,
        "transactionalSenders": transactional,
        "evidence": evidence,
    }
