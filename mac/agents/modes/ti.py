"""Threat Intelligence API mode (periodic poll)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta

import aiohttp

from mac.config import get_settings
from mac.logging_setup import setup_logger
from mac.models import RawEvent, SourceType
from mac.queue import RedisQueue

logger = setup_logger("collector.ti")
settings = get_settings()


class ThreatIntelMode:
    def __init__(self, queue: RedisQueue) -> None:
        self.queue = queue
        self.interval = timedelta(hours=24)
        self.retry_interval = timedelta(hours=1)

    async def run(self, stop_event: asyncio.Event) -> None:
        logger.info("TI mode: poll every 24h")

        while not stop_event.is_set():
            try:
                await self._collect()
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=self.interval.total_seconds())
                    break
                except asyncio.TimeoutError:
                    pass
            except Exception as exc:
                logger.error("TI error: %s, retry in 1h", exc)
                try:
                    await asyncio.wait_for(
                        stop_event.wait(), timeout=self.retry_interval.total_seconds()
                    )
                    break
                except asyncio.TimeoutError:
                    pass

    async def _collect(self) -> None:
        async with aiohttp.ClientSession() as session:
            results: list[dict] = []
            results.extend(await self._fetch_otx(session))
            results.extend(await self._fetch_abuseipdb(session))

            for item in results:
                event = RawEvent(
                    source_type=SourceType.THREAT_INTEL,
                    raw_payload=item,
                    collected_at=datetime.utcnow(),
                    source_id="threat_intel",
                )
                await self.queue.push_raw(event)
            logger.info("Pushed %d TI indicators", len(results))

    async def _fetch_otx(self, session: aiohttp.ClientSession) -> list[dict]:
        if not settings.otx_api_key:
            logger.warning("OTX_API_KEY not set, skip")
            return []
        logger.info("Fetching OTX (stub)")
        return [{"ip": "1.2.3.4", "reputation": "malicious", "source": "otx"}]

    async def _fetch_abuseipdb(self, session: aiohttp.ClientSession) -> list[dict]:
        if not settings.abuseipdb_api_key:
            logger.warning("ABUSEIPDB_API_KEY not set, skip")
            return []
        logger.info("Fetching AbuseIPDB (stub)")
        return []
