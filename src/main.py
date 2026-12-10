"""Main Apify Actor entrypoint supporting both Batch and Standby HTTP/MCP modes."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

from apify import Actor

from .billing import BillingManager
from .models import MAX_DOMAIN_TIMEOUT_SECONDS, InspectOptions
from .pipeline import inspect_domain
from .server import DEFAULT_MAX_CONCURRENCY, run_standby_server

logger = logging.getLogger(__name__)

DEFAULT_STANDBY_PORT = 4321


def resolve_standby_port() -> int:
    """Resolve Standby server port: ACTOR_STANDBY_PORT -> APIFY_CONTAINER_PORT -> 4321."""
    raw = os.environ.get("ACTOR_STANDBY_PORT") or os.environ.get("APIFY_CONTAINER_PORT")
    if raw:
        try:
            port = int(raw)
            if 1 <= port <= 65535:
                return port
        except ValueError:
            pass
    return DEFAULT_STANDBY_PORT


async def _run_batch(actor_input: dict[str, Any], billing: BillingManager) -> None:
    domains = actor_input.get("domains") or []
    if isinstance(domains, str):
        domains = [domains]
    if not isinstance(domains, list) or not domains:
        Actor.log.warning("No 'domains' provided in input. Nothing to inspect.")
        return

    raw_timeout = actor_input.get("timeoutSeconds", MAX_DOMAIN_TIMEOUT_SECONDS)
    try:
        timeout_val = MAX_DOMAIN_TIMEOUT_SECONDS if isinstance(raw_timeout, bool) else float(raw_timeout)
    except (ValueError, TypeError):
        timeout_val = MAX_DOMAIN_TIMEOUT_SECONDS

    raw_selectors = actor_input.get("dkimSelectors") or []
    if isinstance(raw_selectors, str):
        raw_selectors = [raw_selectors]

    options = InspectOptions(
        include_rdap=bool(actor_input.get("includeRdap", True)),
        include_ssl=bool(actor_input.get("includeSsl", True)),
        include_dkim=bool(actor_input.get("includeDkim", True)),
        dkim_selectors=list(raw_selectors) if isinstance(raw_selectors, list) else [],
        timeout_seconds=timeout_val,
    )

    sem = asyncio.Semaphore(DEFAULT_MAX_CONCURRENCY)

    async def process_one(raw_domain: Any) -> None:
        async with sem:
            Actor.log.info("Inspecting domain: %s", raw_domain)
            result = await inspect_domain(str(raw_domain), options=options, billing=billing)
            await Actor.push_data(result)

    await asyncio.gather(*(process_one(d) for d in domains))


async def main() -> None:
    """Apify Actor lifecycle entry point."""
    async with Actor:
        billing = BillingManager(charge_fn=Actor.charge)
        await billing.charge_actor_start()

        is_standby = os.environ.get("APIFY_META_ORIGIN", "").upper() == "STANDBY"
        if is_standby:
            port = resolve_standby_port()
            Actor.log.info("Starting Actor in Standby HTTP + MCP mode on port %d", port)
            await run_standby_server(port=port, billing=billing)
        else:
            actor_input = await Actor.get_input() or {}
            await _run_batch(actor_input, billing)


if __name__ == "__main__":
    asyncio.run(main())
