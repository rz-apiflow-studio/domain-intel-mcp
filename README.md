# Bulk DNS, DMARC, SPF, DKIM & SSL Checker (MCP)

[![Glama MCP Server](https://glama.ai/mcp/servers/rz-apiflow-studio/domain-intel-mcp/badge)](https://glama.ai/mcp/servers/rz-apiflow-studio/domain-intel-mcp)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.rz-apiflow-studio/domain-intel-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.rz-apiflow-studio/domain-intel-mcp)

Protocol-native **AI Agent Tool & MCP Server** for bulk **DNS**, **DMARC**, **SPF**, **DKIM**, **BIMI**, **MTA-STS**, **RDAP**, and **SSL/TLS** domain intelligence. Purpose-built for autonomous AI agents, LLM tool-calling pipelines, cold-email deliverability auditing, B2B lead enrichment (**ESP** fingerprinting), and automated security compliance — available in **Batch mode** and real-time **Standby HTTP / MCP (Model Context Protocol)** mode.

**Zero website scraping. Zero Port 43 WHOIS flakiness. Built-in SSRF protection & 6-second hard latency cap.**

---

## One-Click MCP Install (No API Key Needed — OAuth)

Connect this **Apify Hosted Remote MCP Server** directly to your AI coding assistant or agent with zero manual token setup (OAuth sign-in via Apify):

[![Install in Cursor](https://img.shields.io/badge/Install%20in-Cursor-000000?style=for-the-badge&logo=cursor&logoColor=white)](cursor://anysphere.cursor-deeplink/mcp/install?name=domain-intel-mcp&config=eyJ1cmwiOiJodHRwczovL21jcC5hcGlmeS5jb20%2FdG9vbHM9YXBpZmxvdy1zdHVkaW8vZG9tYWluLWludGVsLW1jcCJ9)
[![Install in VS Code](https://img.shields.io/badge/Install%20in-VS%20Code-007ACC?style=for-the-badge&logo=visualstudiocode&logoColor=white)](vscode:mcp/install?%7B%22name%22%3A%22domain-intel-mcp%22%2C%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fmcp.apify.com%3Ftools%3Dapiflow-studio%2Fdomain-intel-mcp%22%7D)
[![Run on Apify Store](https://img.shields.io/badge/Run%20on-Apify%20Store-00C271?style=for-the-badge&logo=apify&logoColor=white)](https://apify.com/apiflow-studio/domain-intel-mcp)

- **Apify Hosted Remote MCP URL**: `https://mcp.apify.com?tools=apiflow-studio/domain-intel-mcp`
- **Apify Store**: [https://apify.com/apiflow-studio/domain-intel-mcp](https://apify.com/apiflow-studio/domain-intel-mcp)

---

## Why Protocol-Native Domain Intelligence for AI Agents & MCP?

- **Built for AI Agents & LLM Tool-Calling**: Returns deterministic, compact JSON schemas (`emailDeliverabilityScore`, `securityGrade`, `issues[]`, `recommendations[]`) over **MCP JSON-RPC 2.0** (`inspect_domain` tool), Standby HTTP (`POST /inspect`), or high-throughput Batch datasets.
- **Zero Anti-Bot Friction**: Queries authoritative DNS (`dnspython`), official **IANA RDAP** registries, and direct IP-pinned TLS handshakes on port 443. Never sends HTTP GET requests to target company websites.
- **Cold Email & Deliverability Audit**:
  - **SPF**: Full syntax parsing, `include:` extraction, terminal qualifier (`-all` / `~all` / `?all` / `+all`), RFC 7208 10-DNS-lookup limit estimation, and duplicate SPF detection.
  - **DMARC**: Parses `p=` (`none` / `quarantine` / `reject`), `sp=`, `pct=`, `rua=`, `ruf=`, `adkim`, `aspf`.
  - **Top-15 DKIM Probe**: Concurrently probes 15 mainstream DKIM selectors (`selector1`, `selector2`, `k1`, `s1`, `s2`, `default`, `dkim`, `mail`, `smtp`, `mandrill`, `mailgun`, `postmark`, `sendgrid`, plus leading cloud mail selectors) and optional custom selectors. Returns `dkimStatus: "unknown"` when unmatched (never falsely claims "no DKIM").
  - **BIMI & MTA-STS**: Inspects `default._bimi` and `_mta-sts` TXT records (DNS-only).
- **ESP & Security Gateway Fingerprinting**:
  - Automatically identifies **Microsoft 365**, **Zoho Mail**, **Proton Mail**, **Fastmail**, **Proofpoint**, **Mimecast**, **Barracuda**, **SendGrid**, **Mailgun**, **Postmark**, **Mailchimp**, **Cloudflare Email Routing**, **HubSpot**, **Zendesk**, major cloud workspace / transactional SES providers, and **Custom/Self-hosted** setups from MX + SPF + DKIM signals.
- **IP-Pinned SSL/TLS Certificate Inspection**:
  - Connects directly to a validated public IP literal on port 443 with TLS SNI to eliminate DNS rebinding TOCTOU.
  - Extracts `issuer`, `subject`, `sans`, `notBefore`, `notAfter`, `daysRemaining`, `isExpired`, and `tlsVersion` — even for expired or self-signed certificates.
- **Official IANA RDAP Lookup**:
  - Uses cached IANA RDAP DNS Bootstrap JSON with per-registry-host rate limiting and graceful fallback (`rdapStatus: "unsupported_tld"`) for ccTLDs without RDAP endpoints.
- **Actionable Scoring**:
  - Outputs `emailDeliverabilityScore` (`0–100`), `securityGrade` (`A–F`), `issues[]`, and `recommendations[]`.

---

## Security & Reliability

- **Strict SSRF Protection**: Strips schemes/paths, converts IDN domains to ASCII Punycode, rejects raw IP literals, `localhost`, `.local`, `.internal`, `.arpa`, and validates **all** resolved A/AAAA IPs against RFC 1918 private networks, loopback, CGNAT (`100.64.0.0/10`), and cloud metadata (`169.254.169.254`) before any TLS socket connection.
- **Hard 6-Second Per-Domain Cap**: Independent sub-module timeouts ensure slow RDAP or closed port 443 gracefully degrade without blocking DNS/Email-Auth results.
- **512 MB Memory Safe**: Runs under 120 MB RSS with `asyncio.Semaphore(4)` concurrency protection in Standby mode.

---

## Input Example (Batch Mode)

```json
{
  "domains": [
    "stripe.com",
    "github.com"
  ],
  "includeRdap": true,
  "includeSsl": true,
  "includeDkim": true,
  "dkimSelectors": ["custom1"],
  "timeoutSeconds": 6
}
```

## Standby HTTP & MCP Usage

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/health` | `GET` | Health check (`{"status": "ok"}`) |
| `/inspect` | `POST` | Direct JSON API for inspecting a single domain |
| `/mcp` | `POST` | MCP JSON-RPC 2.0 endpoint (`initialize`, `tools/list`, `tools/call` -> `inspect_domain`) |

### MCP Tool Call Example (`POST /mcp`)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "inspect_domain",
    "arguments": {
      "domain": "stripe.com",
      "includeRdap": true,
      "includeSsl": true,
      "includeDkim": true
    }
  }
}
```

---

## Transparent Pay-Per-Event (PPE) Pricing

This Actor uses Apify's transparent **Pay-Per-Event** model with automatic Bronze, Silver, and Gold+ tier discounts:

- **`apify-actor-start`**: `$0.00005` per Actor run startup (volume discounts down to `$0.000035`).
- **`domain-inspected`**: `$0.005` per **successfully inspected public domain** (`status: "ok"`; tier discounts down to `$0.0035`).
- **Zero-Charge Guarantee**: Invalid domains, SSRF-blocked inputs, NXDOMAINs, and full protocol timeouts incur **$0** `domain-inspected` charges.
