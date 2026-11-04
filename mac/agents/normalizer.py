"""Normalizer Agent — converts heterogeneous data to unified JSON."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from mac.agents.base import BaseAgent
from mac.config import get_settings
from mac.models import ErrorEvent, NormalizedEvent, RawEvent, SourceType

settings = get_settings()

NGINX_REGEX = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+) [^"]*" '
    r'(?P<status>\d+) (?P<size>\S+) '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)


class NormalizerAgent(BaseAgent):
    name = "normalizer"

    async def run(self) -> None:
        self.logger.info("Normalizer started")
        while not self.should_stop:
            try:
                item = await self.queue.pop(settings.queue_raw, timeout=5)
                if item:
                    await self._process(item)
            except Exception as exc:
                self.logger.error("Loop error: %s", exc)
                await __import__("asyncio").sleep(1)

    async def _process(self, raw: dict) -> None:
        try:
            event = RawEvent(**raw)
            source = event.source_type

            if source == SourceType.NGINX_ACCESS and isinstance(event.raw_payload, str):
                norm = self._parse_nginx(event.raw_payload)
                if norm:
                    await self.queue.push_normalized(norm)
                else:
                    await self.queue.push_error(
                        ErrorEvent(
                            agent=self.name,
                            error="nginx parse failed",
                            payload=event.raw_payload,
                        )
                    )
            elif source == SourceType.THREAT_INTEL and isinstance(event.raw_payload, dict):
                norm = self._parse_ti(event.raw_payload)
                if norm:
                    await self.queue.push_normalized(norm)
            elif source == SourceType.CSV and isinstance(event.raw_payload, dict):
                for n in self._parse_csv(event.raw_payload):
                    await self.queue.push_normalized(n)
            elif source == SourceType.NETFLOW and isinstance(event.raw_payload, dict):
                norm = self._parse_netflow(event.raw_payload)
                if norm:
                    await self.queue.push_normalized(norm)
            else:
                self.logger.warning("Unknown source: %s", source)
        except Exception as exc:
            self.logger.error("Normalization error: %s", exc)
            await self.queue.push_error(
                ErrorEvent(agent=self.name, error=str(exc), payload=raw)
            )

    def _parse_nginx(self, line: str) -> Optional[NormalizedEvent]:
        m = NGINX_REGEX.match(line)
        if not m:
            return None
        try:
            ts = datetime.strptime(m.group("time").split()[0], "%d/%b/%Y:%H:%M:%S")
        except Exception:
            ts = datetime.utcnow()
        size = m.group("size")
        return NormalizedEvent(
            source_type=SourceType.NGINX_ACCESS,
            timestamp=ts,
            src_ip=m.group("ip"),
            method=m.group("method"),
            uri=m.group("uri"),
            status_code=int(m.group("status")),
            bytes_sent=int(size) if size.isdigit() else None,
            user_agent=m.group("ua"),
            raw_line=line,
        )

    def _parse_ti(self, payload: dict) -> Optional[NormalizedEvent]:
        return NormalizedEvent(
            source_type=SourceType.THREAT_INTEL,
            timestamp=datetime.utcnow(),
            src_ip=payload.get("ip"),
            extra=payload,
        )

    def _parse_csv(self, payload: dict) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        content = payload.get("content", "")
        for i, line in enumerate(content.strip().splitlines()[:100]):
            if i == 0 and "ip" in line.lower():
                continue
            parts = line.split(",")
            if parts:
                events.append(
                    NormalizedEvent(
                        source_type=SourceType.CSV,
                        timestamp=datetime.utcnow(),
                        src_ip=parts[0].strip() or None,
                        extra={"raw_csv_line": line, "filename": payload.get("filename")},
                    )
                )
        return events

    def _parse_netflow(self, payload: dict) -> Optional[NormalizedEvent]:
        return NormalizedEvent(
            source_type=SourceType.NETFLOW,
            timestamp=datetime.utcnow(),
            src_ip=payload.get("src"),
            extra=payload,
        )
