"""Threat Intelligence API mode (periodic poll)."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta
from pathlib import Path

import aiohttp

from mac.config import get_settings
from mac.logging_setup import setup_logger
from mac.models import RawEvent, SourceType
from mac.queue import RedisQueue

logger = setup_logger("collector.ti")
settings = get_settings()

OTX_SUBSCRIBED_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
ABUSEIPDB_BLACKLIST_URL = "https://api.abuseipdb.com/api/v2/blacklist"
_IPV4_TYPES = {"IPv4", "IPv4-ADDR", "ipv4"}
_IPV6_TYPES = {"IPv6", "IPv6-ADDR", "ipv6"}


def merge_indicators(records: list[dict]) -> dict[str, dict]:
    """Collapse per-source hits into the reputation record the enricher stores."""
    merged: dict[str, dict] = {}
    for record in records:
        ip = record.get("ip")
        if not ip:
            continue
        slot = merged.setdefault(
            ip,
            {
                "is_malicious": False,
                "threat_score": 0.0,
                "sources": [],
                "tags": [],
            },
        )
        source = record.get("source")
        if source and source not in slot["sources"]:
            slot["sources"].append(source)
        for tag in record.get("tags") or []:
            if tag and tag not in slot["tags"]:
                slot["tags"].append(tag)
        score = float(record.get("threat_score") or 0)
        slot["threat_score"] = max(float(slot["threat_score"]), score)
        slot["is_malicious"] = bool(
            slot["is_malicious"] or record.get("is_malicious") or score >= 50
        )
    return merged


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
        if not settings.otx_api_key and not settings.abuseipdb_api_key:
            logger.warning(
                "OTX_API_KEY and ABUSEIPDB_API_KEY are not set; "
                "skipping threat intel (no synthetic indicators)"
            )
            return

        timeout = aiohttp.ClientTimeout(total=60)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            otx = await self._fetch_otx(session)
            abuse = await self._fetch_abuseipdb(session)

        otx_ok = otx is not None
        abuse_ok = abuse is not None
        if not otx_ok and not abuse_ok:
            await self._serve_cached()
            return

        records: list[dict] = []
        if otx:
            records.extend(otx)
        if abuse:
            records.extend(abuse)
        merged = merge_indicators(records)
        replace = otx_ok and abuse_ok
        if not replace:
            logger.warning(
                "Partial TI failure; upserting %d indicators without dropping the previous cache",
                len(merged),
            )
        await self._store_cache(merged, replace=replace)

        for ip, reputation in merged.items():
            event = RawEvent(
                source_type=SourceType.THREAT_INTEL,
                raw_payload={"ip": ip, **reputation},
                collected_at=datetime.utcnow(),
                source_id="threat_intel",
            )
            await self.queue.push_raw(event)
        logger.info("Pushed %d TI indicators", len(merged))

    async def _fetch_otx(self, session: aiohttp.ClientSession) -> list[dict] | None:
        """Return indicators, an empty list, or None when the request failed."""
        if not settings.otx_api_key:
            logger.warning("OTX_API_KEY is not set; skipping OTX (no synthetic indicators)")
            return []
        headers = {
            "X-OTX-API-KEY": settings.otx_api_key,
            "User-Agent": "mac-collector/1.0",
            "Accept": "application/json",
        }
        indicators: list[dict] = []
        try:
            for page in range(1, settings.ti_otx_max_pages + 1):
                async with session.get(
                    OTX_SUBSCRIBED_URL,
                    headers=headers,
                    params={"limit": 50, "page": page},
                ) as response:
                    if response.status != 200:
                        body = await response.text()
                        raise RuntimeError(f"OTX HTTP {response.status}: {body[:300]}")
                    payload = await response.json()
                results = payload.get("results") or []
                if not results:
                    break
                indicators.extend(self._otx_indicators(results))
                if not payload.get("next"):
                    break
        except Exception as exc:
            logger.error("OTX request failed, Redis cache unchanged: %s", exc)
            return None
        logger.info("OTX returned %d IP indicators", len(indicators))
        return indicators

    def _otx_indicators(self, pulses: list[dict]) -> list[dict]:
        found: list[dict] = []
        for pulse in pulses:
            tags = [str(tag) for tag in (pulse.get("tags") or []) if tag]
            pulse_name = pulse.get("name")
            if pulse_name:
                tags = tags + [str(pulse_name)]
            for indicator in pulse.get("indicators") or []:
                kind = str(indicator.get("type") or "")
                if kind not in _IPV4_TYPES and kind not in _IPV6_TYPES:
                    continue
                ip = indicator.get("indicator")
                if not ip:
                    continue
                found.append(
                    {
                        "ip": str(ip).strip(),
                        "source": "otx",
                        "tags": tags,
                        "threat_score": 80.0,
                        "is_malicious": True,
                    }
                )
        return found

    async def _fetch_abuseipdb(self, session: aiohttp.ClientSession) -> list[dict] | None:
        if not settings.abuseipdb_api_key:
            logger.warning(
                "ABUSEIPDB_API_KEY is not set; skipping AbuseIPDB (no synthetic indicators)"
            )
            return []
        headers = {
            "Key": settings.abuseipdb_api_key,
            "Accept": "application/json",
            "User-Agent": "mac-collector/1.0",
        }
        params = {
            "confidenceMinimum": settings.abuseipdb_confidence_min,
            "limit": settings.abuseipdb_limit,
        }
        try:
            async with session.get(
                ABUSEIPDB_BLACKLIST_URL, headers=headers, params=params
            ) as response:
                if response.status != 200:
                    body = await response.text()
                    raise RuntimeError(f"AbuseIPDB HTTP {response.status}: {body[:300]}")
                payload = await response.json()
        except Exception as exc:
            logger.error("AbuseIPDB request failed, Redis cache unchanged: %s", exc)
            return None

        indicators: list[dict] = []
        for item in payload.get("data") or []:
            ip = item.get("ipAddress") or item.get("ip")
            if not ip:
                continue
            score = float(item.get("abuseConfidenceScore") or 0)
            tags = []
            country = item.get("countryCode")
            if country:
                tags.append(str(country))
            indicators.append(
                {
                    "ip": str(ip).strip(),
                    "source": "abuseipdb",
                    "tags": tags,
                    "threat_score": score,
                    "is_malicious": score >= 50,
                }
            )
        logger.info("AbuseIPDB returned %d IP indicators", len(indicators))
        return indicators

    async def _store_cache(self, merged: dict[str, dict], *, replace: bool) -> None:
        mapping = {ip: json.dumps(rep, ensure_ascii=False) for ip, rep in merged.items()}
        key = settings.ti_cache_key
        if replace:
            await self.queue.replace_hash(key, mapping)
        elif mapping:
            await self.queue.hset_mapping(key, mapping)
        ttl = int(settings.ti_cache_ttl_hours) * 3600
        if ttl > 0 and (mapping or replace):
            try:
                await self.queue.expire(key, ttl)
            except Exception as exc:
                logger.warning("TI cache TTL was not set: %s", exc)
        self._write_local_cache(merged, replace=replace)

    def _write_local_cache(self, merged: dict[str, dict], *, replace: bool) -> None:
        path = Path(settings.ti_local_cache)
        path.parent.mkdir(parents=True, exist_ok=True)
        existing: dict = {}
        if not replace and path.exists():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning("Local TI cache reset after read error: %s", exc)
                existing = {}
        if replace:
            existing = {}
        existing.update(merged)
        path.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")

    async def _serve_cached(self) -> None:
        """APIs failed. Keep the Redis hash; rehydrate it from the local file if empty."""
        try:
            count = await self.queue.hlen(settings.ti_cache_key)
        except Exception as exc:
            logger.error("Cannot read TI cache in Redis: %s", exc)
            count = 0
        if count:
            logger.warning(
                "TI APIs unavailable; serving last successful Redis cache (%d indicators)",
                count,
            )
            return
        path = Path(settings.ti_local_cache)
        if not path.exists():
            logger.warning("TI APIs unavailable and no local/Redis cache yet")
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.error("Local TI cache is unreadable: %s", exc)
            return
        mapping = {
            ip: json.dumps(rep, ensure_ascii=False) if not isinstance(rep, str) else rep
            for ip, rep in data.items()
        }
        if not mapping:
            logger.warning("TI APIs unavailable and the local cache is empty")
            return
        await self.queue.hset_mapping(settings.ti_cache_key, mapping)
        ttl = int(settings.ti_cache_ttl_hours) * 3600
        if ttl > 0:
            await self.queue.expire(settings.ti_cache_key, ttl)
        logger.warning("TI APIs unavailable; restored %d indicators from %s", len(mapping), path)
