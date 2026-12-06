"""Persistence Agent — batch write to PostgreSQL with a local JSONL buffer."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime
from pathlib import Path
from typing import List

from sqlalchemy import JSON, BigInteger, Column, DateTime, Integer, String, create_engine, inspect
from sqlalchemy.orm import declarative_base, sessionmaker

from mac.agents.base import BaseAgent
from mac.config import get_settings
from mac.models import EnrichedEvent, ErrorEvent

settings = get_settings()
Base = declarative_base()


class RawLog(Base):
    __tablename__ = "raw_logs"

    # init_db.sql uses BIGSERIAL. The partitioned primary key is (id, timestamp);
    # the ORM omits id on INSERT and PostgreSQL fills it from the sequence.
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    source_type = Column(String(50), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    src_ip = Column(String(45), index=True)
    dst_ip = Column(String(45))
    method = Column(String(10))
    uri = Column(String(2048))
    status_code = Column(Integer)
    bytes_sent = Column(BigInteger)
    user_agent = Column(String(512))
    protocol = Column(String(20))
    src_port = Column(Integer)
    dst_port = Column(Integer)
    geo = Column(JSON)
    reputation = Column(JSON)
    uri_meta = Column(JSON)
    user_agent_info = Column(JSON)
    extra = Column(JSON)
    raw_line = Column(String)
    enriched_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow)


class PersistenceAgent(BaseAgent):
    name = "persistence"

    def __init__(self) -> None:
        super().__init__()
        self.engine = None
        self.Session = None
        self.batch: List[EnrichedEvent] = []
        self.batch_size = settings.batch_size
        self.buffer_dir = Path(settings.buffer_dir)

    def _connect_db(self) -> bool:
        try:
            self.engine = create_engine(settings.postgres_dsn, pool_pre_ping=True, pool_size=5)
            with self.engine.connect():
                pass
            if not inspect(self.engine).has_table("raw_logs"):
                self.logger.warning(
                    "raw_logs is missing. Apply configs/init_db.sql for monthly partitions. "
                    "Creating a non-partitioned fallback table."
                )
                Base.metadata.create_all(self.engine)
            self.Session = sessionmaker(bind=self.engine)
            self.logger.info("Connected to PostgreSQL")
            return True
        except Exception as exc:
            self.logger.error("PostgreSQL connection failed: %s", exc)
            self.Session = None
            return False

    def _write_batch(self, events: List[EnrichedEvent]) -> None:
        if not events:
            return
        if not self.Session:
            raise RuntimeError("PostgreSQL session is not available")
        session = self.Session()
        try:
            for ev in events:
                session.add(
                    RawLog(
                        source_type=ev.source_type.value,
                        timestamp=ev.timestamp,
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                        method=ev.method,
                        uri=ev.uri,
                        status_code=ev.status_code,
                        bytes_sent=ev.bytes_sent,
                        user_agent=ev.user_agent,
                        protocol=ev.protocol,
                        src_port=ev.src_port,
                        dst_port=ev.dst_port,
                        geo=ev.geo.model_dump() if ev.geo else None,
                        reputation=ev.reputation.model_dump() if ev.reputation else None,
                        uri_meta=ev.uri_meta.model_dump() if ev.uri_meta else None,
                        user_agent_info=(
                            ev.user_agent_info.model_dump() if ev.user_agent_info else None
                        ),
                        extra=ev.extra,
                        raw_line=ev.raw_line,
                        enriched_at=ev.enriched_at,
                    )
                )
            session.commit()
            self.logger.info("Wrote batch of %d events", len(events))
        except Exception as exc:
            session.rollback()
            self.logger.error("Batch write failed: %s", exc)
            raise
        finally:
            session.close()

    def _spill_buffer(self, events: List[EnrichedEvent]) -> None:
        self.buffer_dir.mkdir(parents=True, exist_ok=True)
        name = (
            f"batch-{datetime.utcnow().strftime('%Y%m%dT%H%M%S%f')}-"
            f"{uuid.uuid4().hex[:8]}.jsonl"
        )
        path = self.buffer_dir / name
        with path.open("w", encoding="utf-8") as handle:
            for event in events:
                handle.write(event.model_dump_json() + "\n")
        self.logger.warning("Spilled %d events to %s", len(events), path)

    def _load_buffer_file(self, path: Path) -> List[EnrichedEvent]:
        events: List[EnrichedEvent] = []
        with path.open(encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(EnrichedEvent.model_validate_json(line))
                except Exception as exc:
                    self.logger.error(
                        "Skipping unreadable buffer line %s:%d: %s", path.name, line_no, exc
                    )
        return events

    def _drain_buffer(self) -> int:
        """Insert buffered JSONL files. Leave a file in place if its write fails."""
        if not self.buffer_dir.is_dir():
            return 0
        files = sorted(self.buffer_dir.glob("batch-*.jsonl"))
        if not files:
            return 0
        if self.Session is None and not self._connect_db():
            return 0
        drained = 0
        for path in files:
            events = self._load_buffer_file(path)
            if events:
                self._write_batch(events)
            path.unlink()
            drained += len(events)
            self.logger.info("Drained %d events from %s", len(events), path.name)
        return drained

    def _persist_batch(self, events: List[EnrichedEvent]) -> bool:
        """Write to PostgreSQL. On failure, keep the batch in the JSONL buffer.

        Returns True when the in-memory batch may be dropped (it is either in
        PostgreSQL or in the local buffer). Returns False when both failed.
        """
        if not events:
            return True
        try:
            self._drain_buffer()
        except Exception as exc:
            self.logger.error("Buffer drain failed: %s", exc)
        try:
            if self.Session is None and not self._connect_db():
                raise RuntimeError("PostgreSQL unavailable")
            self._write_batch(events)
            return True
        except Exception as exc:
            self.logger.error("Batch write failed, spilling to local buffer: %s", exc)
            try:
                self._spill_buffer(events)
                return True
            except Exception as buff_exc:
                self.logger.error(
                    "Local buffer failed, keeping %d events in memory: %s",
                    len(events),
                    buff_exc,
                )
                return False

    async def run(self) -> None:
        self.logger.info("Persistence started (buffer %s)", self.buffer_dir)
        if not self._connect_db():
            self.logger.warning("PostgreSQL unavailable; batches will spill to %s", self.buffer_dir)
        else:
            try:
                self._drain_buffer()
            except Exception as exc:
                self.logger.error("Initial buffer drain failed: %s", exc)

        flush_task = asyncio.create_task(self._flush_loop())
        try:
            while not self.should_stop:
                try:
                    item = await self.queue.pop(settings.queue_enriched, timeout=5)
                    if item:
                        await self._process(item)
                except Exception as exc:
                    self.logger.error("Loop error: %s", exc)
                    await asyncio.sleep(1)
        finally:
            flush_task.cancel()
            if self.batch:
                if self._persist_batch(self.batch):
                    self.batch = []
                else:
                    self.logger.error(
                        "Shutdown with %d events still only in memory", len(self.batch)
                    )

    async def _process(self, data: dict) -> None:
        try:
            event = EnrichedEvent(**data)
            self.batch.append(event)
            if len(self.batch) >= self.batch_size:
                if self._persist_batch(self.batch):
                    self.batch = []
        except Exception as exc:
            self.logger.error("Process error: %s", exc)
            await self.queue.push_error(
                ErrorEvent(agent=self.name, error=str(exc), payload=data)
            )

    async def _flush_loop(self) -> None:
        while not self.should_stop:
            await asyncio.sleep(5)
            if self.batch and self._persist_batch(self.batch):
                self.batch = []
