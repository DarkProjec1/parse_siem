"""Persistence Agent — batch write to PostgreSQL."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import List

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from mac.agents.base import BaseAgent
from mac.config import get_settings
from mac.models import EnrichedEvent, ErrorEvent

settings = get_settings()
Base = declarative_base()


class RawLog(Base):
    __tablename__ = "raw_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    source_type = Column(String(50), nullable=False, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    src_ip = Column(String(45), index=True)
    dst_ip = Column(String(45))
    method = Column(String(10))
    uri = Column(String(2048))
    status_code = Column(Integer)
    bytes_sent = Column(Integer)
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
    enriched_at = Column(DateTime)
    created_at = Column(DateTime, default=datetime.utcnow)


class PersistenceAgent(BaseAgent):
    name = "persistence"

    def __init__(self) -> None:
        super().__init__()
        self.engine = None
        self.Session = None
        self.batch: List[EnrichedEvent] = []
        self.batch_size = settings.batch_size

    def _connect_db(self) -> bool:
        try:
            self.engine = create_engine(settings.postgres_dsn, pool_pre_ping=True, pool_size=5)
            Base.metadata.create_all(self.engine)
            self.Session = sessionmaker(bind=self.engine)
            self.logger.info("Connected to PostgreSQL")
            return True
        except Exception as exc:
            self.logger.error("PostgreSQL connection failed: %s", exc)
            return False

    def _write_batch(self, events: List[EnrichedEvent]) -> None:
        if not events or not self.Session:
            return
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

    async def run(self) -> None:
        self.logger.info("Persistence started")
        if not self._connect_db():
            self.logger.warning("Running without PostgreSQL")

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
                try:
                    self._write_batch(self.batch)
                except Exception:
                    pass

    async def _process(self, data: dict) -> None:
        try:
            event = EnrichedEvent(**data)
            self.batch.append(event)
            if len(self.batch) >= self.batch_size:
                self._write_batch(self.batch)
                self.batch = []
        except Exception as exc:
            self.logger.error("Process error: %s", exc)
            await self.queue.push_error(
                ErrorEvent(agent=self.name, error=str(exc), payload=data)
            )

    async def _flush_loop(self) -> None:
        while not self.should_stop:
            await asyncio.sleep(5)
            if self.batch:
                try:
                    self._write_batch(self.batch)
                    self.batch = []
                except Exception:
                    pass
