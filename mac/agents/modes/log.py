"""Log collection mode (Nginx/Apache access logs, tail -f)."""

from __future__ import annotations

import asyncio
import os
from datetime import datetime
from pathlib import Path

from mac.config import get_settings
from mac.logging_setup import setup_logger
from mac.models import RawEvent, SourceType
from mac.queue import RedisQueue

logger = setup_logger("collector.log")
settings = get_settings()


class LogMode:
    def __init__(self, queue: RedisQueue, log_path: str | None = None) -> None:
        self.queue = queue
        self.log_path = Path(log_path or os.path.join(settings.logs_dir, "access.log"))
        self.position = 0

    async def run(self, stop_event: asyncio.Event) -> None:
        logger.info("Watching log file: %s", self.log_path)

        while not stop_event.is_set():
            try:
                if not self.log_path.exists():
                    logger.warning("Log file not found, waiting...")
                    await asyncio.sleep(5)
                    continue

                with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(self.position)
                    while not stop_event.is_set():
                        line = f.readline()
                        if not line:
                            size = self.log_path.stat().st_size
                            if size < self.position:
                                logger.info("Log rotated, reset position")
                                self.position = 0
                                f.seek(0)
                            else:
                                await asyncio.sleep(0.2)
                            continue

                        self.position = f.tell()
                        await self._push(line.strip())
            except Exception as exc:
                logger.error("Log mode error: %s", exc)
                await asyncio.sleep(5)

    async def _push(self, line: str) -> None:
        if not line:
            return
        event = RawEvent(
            source_type=SourceType.NGINX_ACCESS,
            raw_payload=line,
            collected_at=datetime.utcnow(),
            source_id=str(self.log_path),
        )
        await self.queue.push_raw(event)
        logger.debug("Pushed log line")
