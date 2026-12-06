"""Dispatcher / orchestrator agent — monitors queues and health.

A queue above the threshold is an explicit scale signal in the log
(«scale workers»). This process does not start or scale containers.
The operator adds workers with ``docker compose up --scale ...``.
"""

from __future__ import annotations

import asyncio

from mac.agents.base import BaseAgent
from mac.config import get_settings


class DispatcherAgent(BaseAgent):
    name = "dispatcher"

    def __init__(self) -> None:
        super().__init__()
        s = get_settings()
        self.thresholds = {
            s.queue_raw: 5000,
            s.queue_normalized: 3000,
            s.queue_enriched: 3000,
        }

    async def run(self) -> None:
        self.logger.info("Dispatcher started")
        monitor = asyncio.create_task(self._monitor_queues())
        health = asyncio.create_task(self._health_check())
        try:
            await self._stop.wait()
        finally:
            monitor.cancel()
            health.cancel()

    async def _monitor_queues(self) -> None:
        while not self.should_stop:
            try:
                for qname, limit in self.thresholds.items():
                    length = await self.queue.queue_length(qname)
                    if length > limit:
                        self.logger.warning(
                            "Queue %s growing: %d (threshold %d) → scale workers",
                            qname,
                            length,
                            limit,
                        )
                    else:
                        self.logger.debug("Queue %s: %d", qname, length)
            except Exception as exc:
                self.logger.error("Monitor error: %s", exc)
            await asyncio.sleep(10)

    async def _health_check(self) -> None:
        while not self.should_stop:
            if not await self.queue.health():
                self.logger.error("Redis unreachable!")
            await asyncio.sleep(30)
