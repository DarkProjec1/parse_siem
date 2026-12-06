"""Research-dataset collector.

Watches data/datasets/<name> and pushes mapped events into raw_data_queue.
Log tailing is a separate mode and is not replaced.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from mac.config import get_settings
from mac.datasets import DATASETS, chunk_events, iter_file_events
from mac.logging_setup import setup_logger
from mac.models import RawEvent, SourceType
from mac.queue import RedisQueue

logger = setup_logger("collector.dataset")
settings = get_settings()
ACCEPTED = {".csv", ".tsv", ".log", ".txt", ".raw"}


class DatasetMode:
    def __init__(self, queue: RedisQueue) -> None:
        self.queue = queue
        self.root = Path(settings.datasets_dir)

    async def run(self, stop_event: asyncio.Event) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        for name in DATASETS:
            (self.root / name).mkdir(parents=True, exist_ok=True)
        logger.info("Dataset directory: %s", self.root)
        seen: set[str] = set()
        while not stop_event.is_set():
            for path in sorted(self.root.rglob("*")):
                if stop_event.is_set():
                    break
                if not path.is_file() or path.suffix.lower() not in ACCEPTED:
                    continue
                key = str(path.resolve())
                marker = path.with_name(path.name + ".imported")
                if key in seen or marker.exists():
                    continue
                try:
                    count = await self._import(path)
                    marker.write_text(f"{count}\n", encoding="utf-8")
                    seen.add(key)
                    logger.info("Imported %s events from %s", count, path)
                except Exception as exc:
                    logger.error("Dataset import failed for %s: %s", path, exc)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=5)
                break
            except asyncio.TimeoutError:
                pass

    async def _import(self, path: Path) -> int:
        count = 0
        events = iter_file_events(path, max_rows=settings.dataset_max_rows)
        for batch in chunk_events(events, settings.csv_chunk_rows):
            raw = RawEvent(
                source_type=SourceType.DATASET,
                raw_payload={"filename": path.name, "events": batch},
                source_id=str(path),
            )
            await self.queue.push_raw(raw)
            count += len(batch)
        return count
