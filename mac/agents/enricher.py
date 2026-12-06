"""Enricher Agent — GeoIP, reputation, User-Agent, URI metadata."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from mac.agents.base import BaseAgent
from mac.config import get_settings
from mac.datasets import apply_dataset_label
from mac.models import (
    EnrichedEvent,
    ErrorEvent,
    GeoInfo,
    NormalizedEvent,
    ReputationInfo,
    UriMeta,
    UserAgentInfo,
)

settings = get_settings()

try:
    import geoip2.database

    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False

try:
    from user_agents import parse as parse_ua

    UA_AVAILABLE = True
except ImportError:
    UA_AVAILABLE = False


class EnricherAgent(BaseAgent):
    name = "enricher"

    def __init__(self) -> None:
        super().__init__()
        self.geo_reader = None

        if GEOIP_AVAILABLE and Path(settings.geoip_db_path).exists():
            try:
                self.geo_reader = geoip2.database.Reader(settings.geoip_db_path)
                self.logger.info("GeoIP DB loaded")
            except Exception as exc:
                self.logger.warning("GeoIP load failed: %s", exc)

    async def run(self) -> None:
        self.logger.info("Enricher started")
        while not self.should_stop:
            try:
                item = await self.queue.pop(settings.queue_normalized, timeout=5)
                if item:
                    await self._process(item)
            except Exception as exc:
                self.logger.error("Loop error: %s", exc)
                await __import__("asyncio").sleep(1)

        if self.geo_reader:
            self.geo_reader.close()

    async def _process(self, data: dict) -> None:
        try:
            norm = NormalizedEvent(**data)
            reputation = apply_dataset_label(
                await self._reputation(norm.src_ip),
                norm.extra,
            )
            enriched = EnrichedEvent(
                **norm.model_dump(),
                geo=self._geo(norm.src_ip),
                reputation=reputation,
                uri_meta=self._uri(norm.uri),
                user_agent_info=self._ua(norm.user_agent),
                enriched_at=datetime.utcnow(),
            )
            await self.queue.push_enriched(enriched)
            self.logger.debug("Enriched IP %s", norm.src_ip)
        except Exception as exc:
            self.logger.error("Enrich error: %s", exc)
            await self.queue.push_error(
                ErrorEvent(agent=self.name, error=str(exc), payload=data)
            )

    def _geo(self, ip: Optional[str]) -> Optional[GeoInfo]:
        if not ip or not self.geo_reader:
            return None
        try:
            r = self.geo_reader.city(ip)
            return GeoInfo(
                country=r.country.iso_code,
                city=r.city.name,
                lat=r.location.latitude,
                lng=r.location.longitude,
            )
        except Exception:
            return None

    async def _reputation(self, ip: Optional[str]) -> ReputationInfo:
        """Read the collector's Redis hash (TI_CACHE_KEY). Missing keys are unknown, not malicious."""
        if not ip:
            return ReputationInfo()
        try:
            raw = await self.queue.hget(settings.ti_cache_key, ip)
        except Exception as exc:
            self.logger.warning("Reputation cache read failed: %s", exc)
            return ReputationInfo()
        if not raw:
            return ReputationInfo()
        try:
            return ReputationInfo(**json.loads(raw))
        except Exception as exc:
            self.logger.warning("Reputation cache payload invalid for %s: %s", ip, exc)
            return ReputationInfo()

    def _ua(self, ua_str: Optional[str]) -> Optional[UserAgentInfo]:
        if not ua_str:
            return None
        if not UA_AVAILABLE:
            return UserAgentInfo(raw=ua_str)
        try:
            ua = parse_ua(ua_str)
            return UserAgentInfo(
                browser=f"{ua.browser.family} {ua.browser.version_string}".strip(),
                os=f"{ua.os.family} {ua.os.version_string}".strip(),
                device=ua.device.family,
                is_bot=ua.is_bot,
                raw=ua_str,
            )
        except Exception:
            return UserAgentInfo(raw=ua_str)

    def _uri(self, uri: Optional[str]) -> Optional[UriMeta]:
        if not uri:
            return None
        try:
            parsed = urlparse(uri)
            path = parsed.path or "/"
            parts = [p for p in path.split("/") if p]
            is_admin = any(
                p.lower() in ("admin", "wp-admin", "administrator", "manage", "panel")
                for p in parts
            )
            ext = None
            if "." in path.split("/")[-1]:
                ext = path.split(".")[-1].lower()
            params = {k: v[0] if v else "" for k, v in parse_qs(parsed.query).items()}
            return UriMeta(
                depth=len(parts),
                is_admin_path=is_admin,
                extension=ext,
                query_params=params,
            )
        except Exception:
            return None
