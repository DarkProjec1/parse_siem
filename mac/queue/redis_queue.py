"""Async Redis queue client."""

from __future__ import annotations

import json
import logging
from typing import Optional, Union

import redis.asyncio as redis
from pydantic import BaseModel
from redis.asyncio import Redis

from mac.config import get_settings
from mac.models import EnrichedEvent, ErrorEvent, NormalizedEvent, RawEvent

logger = logging.getLogger(__name__)


class RedisQueue:
    def __init__(self) -> None:
        self.settings = get_settings()
        self._client: Optional[Redis] = None

    async def connect(self) -> Redis:
        if self._client is None:
            self._client = redis.from_url(
                self.settings.redis_url,
                encoding="utf-8",
                decode_responses=True,
            )
            await self._client.ping()
            logger.info("Connected to Redis: %s", self.settings.redis_url)
        return self._client

    async def close(self) -> None:
        if self._client:
            await self._client.close()
            self._client = None

    async def push(self, queue: str, data: Union[dict, BaseModel]) -> None:
        client = await self.connect()
        payload = data.model_dump(mode="json") if hasattr(data, "model_dump") else data
        await client.rpush(queue, json.dumps(payload, default=str))

    async def pop(self, queue: str, timeout: int = 0) -> Optional[dict]:
        client = await self.connect()
        result = await client.blpop(queue, timeout=timeout)
        if result is None:
            return None
        _, raw = result
        return json.loads(raw)

    async def push_raw(self, event: RawEvent) -> None:
        await self.push(self.settings.queue_raw, event)

    async def push_normalized(self, event: NormalizedEvent) -> None:
        await self.push(self.settings.queue_normalized, event)

    async def push_enriched(self, event: EnrichedEvent) -> None:
        await self.push(self.settings.queue_enriched, event)

    async def push_error(self, event: ErrorEvent) -> None:
        await self.push(self.settings.queue_error, event)

    async def queue_length(self, queue: str) -> int:
        client = await self.connect()
        return await client.llen(queue)

    async def health(self) -> bool:
        try:
            client = await self.connect()
            return bool(await client.ping())
        except Exception:
            return False
