"""NetFlow / IPFIX UDP receiver mode."""

from __future__ import annotations

import asyncio
import socket
from datetime import datetime

from mac.config import get_settings
from mac.logging_setup import setup_logger
from mac.models import RawEvent, SourceType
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
                event = RawEvent(
                    source_type=SourceType.NETFLOW,
                    raw_payload={
                        "src": addr[0],
                        "data_hex": data.hex()[:200],
                        "length": len(data),
                    },
                    collected_at=datetime.utcnow(),
                    source_id=f"netflow:{addr[0]}",
                )
                await self.queue.push_raw(event)
                logger.debug("Packet from %s (%d B)", addr[0], len(data))
            except Exception as exc:
                if not stop_event.is_set():
                    logger.error("NetFlow error: %s", exc)
                    await asyncio.sleep(1)

        if self.sock:
            self.sock.close()
