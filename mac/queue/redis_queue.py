"""Async Redis queue client with reconnect."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Awaitable, Callable, Optional, TypeVar, Union

import redis.asyncio as redis
from pydantic import BaseModel
from redis.asyncio import Redis
from redis.exceptions import RedisError

from mac.config import get_settings
from mac.models import EnrichedEvent, ErrorEvent, NormalizedEvent, RawEvent

logger = logging.getLogger(__name__)

T = TypeVar("T")


class RedisUnavailable(Exception):
    """Raised when waiting for Redis is aborted because the agent is stopping."""


class RedisQueue:
    def __init__(self) -> None:
        self.settings = get_settings()
        self._client: Optional[Redis] = None
        self._stop: Optional[asyncio.Event] = None

    def bind_stop(self, stop: asyncio.Event) -> None:
        self._stop = stop

    def _stopped(self) -> bool:
        return self._stop is not None and self._stop.is_set()

    async def _reset(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            try:
                await client.aclose()
            except Exception:
                try:
                    await client.close()
                except Exception:
                    pass

    async def _connect_once(self) -> Redis:
        if self._client is not None:
            return self._client
        client = redis.from_url(
            self.settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
        )
        try:
            await client.ping()
        except Exception:
            try:
                await client.aclose()
            except Exception:
                try:
                    await client.close()
                except Exception:
                    pass
            raise
        self._client = client
        logger.info("Connected to Redis at %s:%s", self.settings.redis_host, self.settings.redis_port)
        return client

    async def _sleep_backoff(self, delay: float) -> bool:
        """Sleep up to `delay` seconds. Return True if the agent is stopping."""
        waited = 0.0
        while waited < delay:
            if self._stopped():
                return True
            chunk = min(0.25, delay - waited)
            await asyncio.sleep(chunk)
            waited += chunk
        return self._stopped()

    async def _execute(self, operation: Callable[[Redis], Awaitable[T]]) -> T:
        """Run a Redis command, reconnecting with capped exponential backoff.

        Waits until Redis is back. Does not drop the command. Aborts only when
        the bound stop event is set.
        """
        delay = self.settings.redis_retry_base_delay
        attempt = 0
        while True:
            if self._stopped():
                raise RedisUnavailable("agent stopping while waiting for Redis")
            try:
                client = await self._connect_once()
                return await operation(client)
            except RedisUnavailable:
                raise
            except (RedisError, OSError, ConnectionError, TimeoutError) as exc:
                attempt += 1
                logger.warning(
                    "Redis operation failed (attempt %d): %s; retry in %.1fs",
                    attempt,
                    exc,
                    delay,
                )
                await self._reset()
                if await self._sleep_backoff(delay):
                    raise RedisUnavailable("agent stopping while waiting for Redis") from exc
                delay = min(delay * 2, self.settings.redis_retry_max_delay)

    async def connect(self) -> Redis:
        async def _ping(client: Redis) -> Redis:
            await client.ping()
            return client

        return await self._execute(_ping)

    async def close(self) -> None:
        await self._reset()

    async def push(self, queue: str, data: Union[dict, BaseModel]) -> None:
        payload = data.model_dump(mode="json") if hasattr(data, "model_dump") else data
        raw = json.dumps(payload, default=str)

        async def _op(client: Redis) -> None:
            await client.rpush(queue, raw)

        await self._execute(_op)

    async def pop(self, queue: str, timeout: int = 0) -> Optional[dict]:
        async def _op(client: Redis):
            return await client.blpop(queue, timeout=timeout)

        try:
            result = await self._execute(_op)
        except RedisUnavailable:
            return None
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
        async def _op(client: Redis) -> int:
            return int(await client.llen(queue))

        return await self._execute(_op)

    async def health(self) -> bool:
        """Single ping. False when Redis is down (does not block the caller)."""
        try:
            client = await self._connect_once()
            return bool(await client.ping())
        except Exception:
            await self._reset()
            return False

    async def hget(self, key: str, field: str) -> Optional[str]:
        async def _op(client: Redis) -> Optional[str]:
            return await client.hget(key, field)

        return await self._execute(_op)

    async def hlen(self, key: str) -> int:
        async def _op(client: Redis) -> int:
            return int(await client.hlen(key))

        return await self._execute(_op)

    async def hset_mapping(self, key: str, mapping: dict[str, str]) -> None:
        if not mapping:
            return
        items = list(mapping.items())
        for offset in range(0, len(items), 500):
            chunk = dict(items[offset : offset + 500])

            async def _op(client: Redis, payload: dict[str, str] = chunk) -> None:
                await client.hset(key, mapping=payload)

            await self._execute(_op)

    async def expire(self, key: str, seconds: int) -> None:
        async def _op(client: Redis) -> None:
            await client.expire(key, seconds)

        await self._execute(_op)

    async def delete(self, key: str) -> None:
        async def _op(client: Redis) -> None:
            await client.delete(key)

        await self._execute(_op)

    async def rename(self, source: str, destination: str) -> None:
        async def _op(client: Redis) -> None:
            await client.rename(source, destination)

        await self._execute(_op)

    async def replace_hash(self, key: str, mapping: dict[str, str]) -> None:
        """Replace a hash atomically enough for a single collector (staging + RENAME)."""
        if not mapping:
            await self.delete(key)
            return
        staging = f"{key}:staging"
        await self.delete(staging)
        await self.hset_mapping(staging, mapping)
        await self.rename(staging, key)
