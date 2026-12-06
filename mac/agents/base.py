"""Abstract base agent."""

from __future__ import annotations

import abc
import asyncio
import signal
from typing import Optional

from mac.logging_setup import setup_logger
from mac.queue import RedisQueue
from mac.queue.redis_queue import RedisUnavailable


class BaseAgent(abc.ABC):
    """Common lifecycle for all agents."""

    name: str = "base"

    def __init__(self) -> None:
        self.logger = setup_logger(self.name)
        self.queue = RedisQueue()
        self._stop = asyncio.Event()

    @abc.abstractmethod
    async def run(self) -> None:
        """Main agent loop. Must respect self._stop."""

    def stop(self) -> None:
        self._stop.set()

    @property
    def should_stop(self) -> bool:
        return self._stop.is_set()

    async def start(self) -> None:
        self.logger.info("%s starting", self.name)
        self.queue.bind_stop(self._stop)
        try:
            try:
                await self.queue.connect()
            except RedisUnavailable:
                self.logger.info("%s stopped before Redis became available", self.name)
                return
            if self.should_stop:
                return
            await self.run()
        finally:
            await self.queue.close()
            self.logger.info("%s stopped", self.name)

    def install_signal_handlers(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.stop)
            except NotImplementedError:
                pass
