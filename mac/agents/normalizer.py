"""Normalizer Agent — converts heterogeneous data to unified JSON."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Optional

from mac.agents.base import BaseAgent
from mac.config import get_settings
from mac.datasets import normalize_dataset_chunk
from mac.models import ErrorEvent, NormalizedEvent, RawEvent, SourceType
from mac.parsers import parse_access_log, parse_csv_payload

settings = get_settings()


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
                await asyncio.sleep(1)

    async def _process(self, raw: dict) -> None:
        try:
            event = RawEvent(**raw)
            source = event.source_type

            if source in (SourceType.NGINX_ACCESS, SourceType.APACHE_ACCESS) and isinstance(
                event.raw_payload, str
            ):
                norm = parse_access_log(event.raw_payload, source)
                if norm:
                    await self.queue.push_normalized(norm)
                else:
                    await self.queue.push_error(
                        ErrorEvent(
                            agent=self.name,
                            error="access log parse failed",
                            payload=event.raw_payload,
                        )
                    )
            elif source == SourceType.THREAT_INTEL and isinstance(event.raw_payload, dict):
                norm = self._parse_ti(event.raw_payload)
                if norm:
                    await self.queue.push_normalized(norm)
                else:
                    await self.queue.push_error(
                        ErrorEvent(
                            agent=self.name,
                            error="threat intel record has no ip",
                            payload=event.raw_payload,
                        )
                    )
            elif source == SourceType.CSV and isinstance(event.raw_payload, dict):
                events, errors = parse_csv_payload(event.raw_payload)
                for item in events:
                    await self.queue.push_normalized(item)
                for index, message in errors:
                    await self.queue.push_error(
                        ErrorEvent(
                            agent=self.name,
                            error=f"csv row {index}: {message}",
                            payload={
                                "filename": event.raw_payload.get("filename"),
                                "row": index,
                            },
                        )
                    )
            elif source == SourceType.NETFLOW and isinstance(event.raw_payload, dict):
                events, error = self._parse_netflow(event.raw_payload)
                for item in events:
                    await self.queue.push_normalized(item)
                if error:
                    await self.queue.push_error(
                        ErrorEvent(
                            agent=self.name,
                            error=error,
                            payload=event.raw_payload,
                        )
                    )
            elif source == SourceType.DATASET and isinstance(event.raw_payload, dict):
                for item in normalize_dataset_chunk(event.raw_payload):
                    await self.queue.push_normalized(item)
            else:
                self.logger.warning("Unknown source: %s", source)
                await self.queue.push_error(
                    ErrorEvent(
                        agent=self.name,
                        error=f"unknown source {source}",
                        payload=event.raw_payload if isinstance(event.raw_payload, (str, dict)) else str(event.raw_payload),
                    )
                )
        except Exception as exc:
            self.logger.error("Normalization error: %s", exc)
            await self.queue.push_error(
                ErrorEvent(agent=self.name, error=str(exc), payload=raw)
            )

    def _parse_nginx(self, line: str) -> Optional[NormalizedEvent]:
        return parse_access_log(line, SourceType.NGINX_ACCESS)

    def _parse_ti(self, payload: dict) -> Optional[NormalizedEvent]:
        ip = payload.get("ip")
        if not ip:
            return None
        return NormalizedEvent(
            source_type=SourceType.THREAT_INTEL,
            timestamp=datetime.utcnow(),
            src_ip=ip,
            extra=payload,
        )

    def _parse_csv(self, payload: dict) -> list[NormalizedEvent]:
        events, _errors = parse_csv_payload(payload)
        return events

    def _parse_netflow(self, payload: dict) -> tuple[list[NormalizedEvent], Optional[str]]:
        version = payload.get("version")
        flows = payload.get("flows")
        if flows is None and version is None:
            # Legacy collector payload: exporter address and a hex dump.
            return [
                NormalizedEvent(
                    source_type=SourceType.NETFLOW,
                    timestamp=datetime.utcnow(),
                    src_ip=payload.get("src") or payload.get("exporter"),
                    extra=payload,
                )
            ], None

        if version not in (None, 5, 9, 10) and not flows:
            return [], f"unsupported netflow version {version}"

        unix_secs = payload.get("unix_secs")
        try:
            timestamp = datetime.utcfromtimestamp(int(unix_secs)) if unix_secs else datetime.utcnow()
        except (TypeError, ValueError, OSError):
            timestamp = datetime.utcnow()

        events: list[NormalizedEvent] = []
        flow_errors: list[str] = []
        for index, flow in enumerate(flows or []):
            try:
                events.append(
                    NormalizedEvent(
                        source_type=SourceType.NETFLOW,
                        timestamp=timestamp,
                        src_ip=flow.get("src_ip"),
                        dst_ip=flow.get("dst_ip"),
                        src_port=flow.get("src_port"),
                        dst_port=flow.get("dst_port"),
                        protocol=flow.get("protocol"),
                        bytes_sent=flow.get("bytes"),
                        extra={
                            "exporter": payload.get("exporter") or payload.get("src"),
                            "version": version,
                            "packets": flow.get("packets"),
                            "protocol_number": flow.get("protocol_number"),
                            "tcp_flags": flow.get("tcp_flags"),
                            "decode": payload.get("decode"),
                        },
                    )
                )
            except Exception as exc:
                flow_errors.append(f"flow {index}: {exc}")

        if events or version == 5:
            return events, "; ".join(flow_errors) or None

        if version in (9, 10):
            return [
                NormalizedEvent(
                    source_type=SourceType.NETFLOW,
                    timestamp=timestamp,
                    extra={
                        "exporter": payload.get("exporter") or payload.get("src"),
                        "version": version,
                        "decode": payload.get("decode"),
                        "count": payload.get("count"),
                        "source_id": payload.get("source_id"),
                        "observation_domain": payload.get("observation_domain"),
                        "flowsets": payload.get("flowsets"),
                    },
                )
            ], None

        if payload.get("error"):
            return [], str(payload["error"])
        return [], "netflow payload has no flows"
