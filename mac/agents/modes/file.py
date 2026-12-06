"""CSV file monitor mode."""

from __future__ import annotations

import asyncio
import csv
import shutil
from datetime import datetime
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from mac.config import get_settings
from mac.logging_setup import setup_logger
from mac.models import RawEvent, SourceType
from mac.parsers import chunk_csv_rows
from mac.queue import RedisQueue

logger = setup_logger("collector.file")
settings = get_settings()


class _CSVHandler(FileSystemEventHandler):
    def __init__(self, queue: RedisQueue, loop: asyncio.AbstractEventLoop) -> None:
        self.queue = queue
        self.loop = loop
        self.archive = Path(settings.archive_dir)
        self.errors = Path(settings.errors_dir)
        self.archive.mkdir(parents=True, exist_ok=True)
        self.errors.mkdir(parents=True, exist_ok=True)

    def on_created(self, event) -> None:  # type: ignore[no-untyped-def]
        if event.is_directory:
            return
        path = Path(event.src_path)
        if path.suffix.lower() != ".csv":
            return
        logger.info("New CSV: %s", path.name)
        asyncio.run_coroutine_threadsafe(self._process(path), self.loop)

    async def _process(self, path: Path) -> None:
        try:
            await asyncio.sleep(1)
            chunk_count = 0
            row_count = 0
            with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                reader = csv.reader(handle)
                for index, chunk in enumerate(
                    chunk_csv_rows(reader, settings.csv_chunk_rows)
                ):
                    chunk_count += 1
                    row_count += len(chunk["rows"])
                    event = RawEvent(
                        source_type=SourceType.CSV,
                        raw_payload={
                            "filename": path.name,
                            "chunk": index,
                            "header": chunk["header"],
                            "rows": chunk["rows"],
                        },
                        collected_at=datetime.utcnow(),
                        source_id=str(path),
                    )
                    await self.queue.push_raw(event)
            if chunk_count == 0:
                path.unlink(missing_ok=True)
                return
            shutil.move(str(path), str(self.archive / path.name))
            logger.info("Archived: %s (%d rows, %d chunks)", path.name, row_count, chunk_count)
        except Exception as exc:
            logger.error("CSV process error: %s", exc)
            try:
                shutil.move(str(path), str(self.errors / path.name))
            except Exception:
                pass


class FileMode:
    def __init__(self, queue: RedisQueue) -> None:
        self.queue = queue
        self.observer: Observer | None = None

    async def run(self, stop_event: asyncio.Event) -> None:
        logger.info("Watching CSV dir: %s", settings.csv_dir)
        loop = asyncio.get_running_loop()
        handler = _CSVHandler(self.queue, loop)
        self.observer = Observer()
        self.observer.schedule(handler, settings.csv_dir, recursive=False)
        self.observer.start()

        try:
            while not stop_event.is_set():
                await asyncio.sleep(1)
        finally:
            if self.observer:
                self.observer.stop()
                self.observer.join()
