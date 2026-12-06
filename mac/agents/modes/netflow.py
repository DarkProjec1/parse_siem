"""NetFlow / IPFIX UDP receiver mode."""

from __future__ import annotations

import asyncio
import socket
from datetime import datetime

from mac.config import get_settings
from mac.logging_setup import setup_logger
from mac.models import ErrorEvent, RawEvent, SourceType
from mac.parsers import NetFlowDecodeError, UnsupportedNetFlowVersion, decode_netflow
from mac.queue import RedisQueue

logger = setup_logger("collector.netflow")
settings = get_settings()


class NetFlowMode:
    def __init__(self, queue: RedisQueue) -> None:
        self.queue = queue
        self.sock: socket.socket | None = None

    async def run(self, stop_event: asyncio.Event) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", settings.netflow_port))
        self.sock.setblocking(False)
        logger.info("Listening NetFlow on UDP %d", settings.netflow_port)

        loop = asyncio.get_running_loop()
        while not stop_event.is_set():
            try:
                data, addr = await loop.sock_recvfrom(self.sock, 65535)
                await self._handle(data, addr[0])
            except Exception as exc:
                if not stop_event.is_set():
                    logger.error("NetFlow error: %s", exc)
                    await asyncio.sleep(1)

        if self.sock:
            self.sock.close()

    async def _handle(self, data: bytes, exporter: str) -> None:
        try:
            decoded = decode_netflow(data)
        except UnsupportedNetFlowVersion as exc:
            logger.warning("Unsupported NetFlow version from %s: %s", exporter, exc)
            await self.queue.push_error(
                ErrorEvent(
                    agent="collector.netflow",
                    error=str(exc),
                    payload={
                        "exporter": exporter,
                        "version": exc.version,
                        "length": len(data),
                        "data_hex": data[:64].hex(),
                    },
                )
            )
            return
        except NetFlowDecodeError as exc:
            logger.warning("NetFlow decode error from %s: %s", exporter, exc)
            await self.queue.push_error(
                ErrorEvent(
                    agent="collector.netflow",
                    error=str(exc),
                    payload={
                        "exporter": exporter,
                        "length": len(data),
                        "data_hex": data[:64].hex(),
                    },
                )
            )
            return

        event = RawEvent(
            source_type=SourceType.NETFLOW,
            raw_payload={"exporter": exporter, **decoded},
            collected_at=datetime.utcnow(),
            source_id=f"netflow:{exporter}",
        )
        await self.queue.push_raw(event)
        logger.debug(
            "Packet from %s version %s (%d flows)",
            exporter,
            decoded.get("version"),
            len(decoded.get("flows") or []),
        )
