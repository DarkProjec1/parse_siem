"""
Unified Collector Agent.

One agent type, N instances. Mode selects the data source:
  log | ti | file | netflow
"""

from __future__ import annotations

from mac.agents.base import BaseAgent
from mac.agents.modes import MODES
from mac.config import get_settings


class CollectorAgent(BaseAgent):
    name = "collector"

    def __init__(self, mode: str | None = None) -> None:
        super().__init__()
        settings = get_settings()
        self.mode = (mode or settings.collector_mode).lower()
        self.instance_id = settings.collector_id

        if self.mode not in MODES:
            raise ValueError(f"Unknown mode '{self.mode}'. Allowed: {list(MODES)}")

        self.name = f"collector.{self.mode}"
        self.logger = __import__("mac.logging_setup", fromlist=["setup_logger"]).setup_logger(
            self.name
        )

    async def run(self) -> None:
        self.logger.info(
            "Collector started | mode=%s | instance=%s", self.mode, self.instance_id
        )
        mode_cls = MODES[self.mode]
        mode = mode_cls(self.queue)
        await mode.run(self._stop)
