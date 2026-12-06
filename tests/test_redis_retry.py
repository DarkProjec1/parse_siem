"""Redis reconnect retries without a live server."""

import pytest

from mac.queue.redis_queue import RedisQueue, RedisUnavailable


class _Client:
    def __init__(self, fail_times: int) -> None:
        self.fail_times = fail_times
        self.pushes = 0

    async def rpush(self, queue: str, payload: str) -> int:
        self.pushes += 1
        if self.pushes <= self.fail_times:
            raise ConnectionError("redis down")
        return 1

    async def ping(self) -> bool:
        raise ConnectionError("redis down")

    async def aclose(self) -> None:
        return None


async def test_push_retries_until_redis_accepts_the_command():
    queue = RedisQueue()
    client = _Client(fail_times=2)

    async def connect_once():
        return client

    async def no_sleep(_delay: float) -> bool:
        return False

    queue._connect_once = connect_once  # type: ignore[method-assign]
    queue._sleep_backoff = no_sleep  # type: ignore[method-assign]
    await queue.push("raw_data_queue", {"ok": True})
    assert client.pushes == 3


async def test_health_does_not_block_when_redis_is_down():
    queue = RedisQueue()

    async def connect_once():
        raise ConnectionError("redis down")

    queue._connect_once = connect_once  # type: ignore[method-assign]
    assert await queue.health() is False


async def test_wait_stops_when_the_agent_is_stopping():
    queue = RedisQueue()

    class _Stop:
        def is_set(self) -> bool:
            return True

    queue.bind_stop(_Stop())  # type: ignore[arg-type]
    with pytest.raises(RedisUnavailable):
        await queue.connect()
