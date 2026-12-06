"""In-process pipeline: raw log line -> normalized -> enriched, no live services."""

from datetime import datetime

from mac.agents.enricher import EnricherAgent
from mac.agents.modes.netflow import NetFlowMode
from mac.agents.normalizer import NormalizerAgent
from mac.models import RawEvent, SourceType
from mac.parsers import V5_HEADER, V5_RECORD
import socket
import struct


class MemoryQueue:
    def __init__(self) -> None:
        self.normalized: list[dict] = []
        self.enriched: list[dict] = []
        self.errors: list[dict] = []
        self.raw: list[dict] = []
        self.cache: dict[str, str] = {}

    async def push_normalized(self, event) -> None:
        self.normalized.append(event.model_dump(mode="json"))

    async def push_enriched(self, event) -> None:
        self.enriched.append(event.model_dump(mode="json"))

    async def push_error(self, event) -> None:
        self.errors.append(event.model_dump(mode="json"))

    async def push_raw(self, event) -> None:
        self.raw.append(event.model_dump(mode="json"))

    async def hget(self, key: str, field: str) -> str | None:
        return self.cache.get(field)


LINE = (
    '10.0.0.5 - - [03/Dec/2026:10:00:00 +0000] '
    '"GET /admin/login HTTP/1.1" 404 123 "-" "curl/7.88.1"'
)


async def test_nginx_line_reaches_enriched_event():
    queue = MemoryQueue()
    queue.cache["10.0.0.5"] = (
        '{"is_malicious": false, "threat_score": 0, "sources": [], "tags": []}'
    )
    normalizer = NormalizerAgent()
    normalizer.queue = queue
    raw = RawEvent(
        source_type=SourceType.NGINX_ACCESS,
        raw_payload=LINE,
        collected_at=datetime(2026, 12, 3, 10, 0, 1),
    )
    await normalizer._process(raw.model_dump(mode="json"))
    assert len(queue.normalized) == 1
    assert queue.errors == []

    enricher = EnricherAgent()
    enricher.queue = queue
    await enricher._process(queue.normalized[0])
    assert len(queue.enriched) == 1
    event = queue.enriched[0]
    assert event["src_ip"] == "10.0.0.5"
    assert event["status_code"] == 404
    assert event["uri_meta"]["is_admin_path"] is True
    assert event["user_agent_info"]["raw"] == "curl/7.88.1"
    assert event["reputation"]["is_malicious"] is False


async def test_bad_line_stays_on_the_error_queue():
    queue = MemoryQueue()
    normalizer = NormalizerAgent()
    normalizer.queue = queue
    raw = RawEvent(
        source_type=SourceType.NGINX_ACCESS,
        raw_payload="this is not a log",
        collected_at=datetime.utcnow(),
    )
    await normalizer._process(raw.model_dump(mode="json"))
    assert queue.normalized == []
    assert queue.errors
    assert "parse failed" in queue.errors[0]["error"]


def _one_v5_flow() -> bytes:
    header = V5_HEADER.pack(5, 1, 1, 1_700_000_000, 0, 1, 0, 0, 0)
    src = struct.unpack("!I", socket.inet_aton("192.0.2.10"))[0]
    dst = struct.unpack("!I", socket.inet_aton("192.0.2.20"))[0]
    record = V5_RECORD.pack(
        src, dst, 0, 1, 2, 2, 80, 0, 0, 12345, 80, 0, 0, 17, 0, 0, 0, 0, 0, 0
    )
    return header + record


async def test_netflow_v5_packet_and_unknown_version():
    queue = MemoryQueue()
    mode = NetFlowMode(queue)
    await mode._handle(_one_v5_flow(), "172.16.0.9")
    assert len(queue.raw) == 1
    payload = queue.raw[0]["raw_payload"]
    assert payload["flows"][0]["src_ip"] == "192.0.2.10"
    assert payload["flows"][0]["dst_port"] == 80
    assert payload["flows"][0]["protocol"] == "UDP"
    assert payload["flows"][0]["bytes"] == 80

    normalizer = NormalizerAgent()
    normalizer.queue = queue
    await normalizer._process(queue.raw[0])
    assert len(queue.normalized) == 1
    assert queue.normalized[0]["src_ip"] == "192.0.2.10"
    assert queue.normalized[0]["dst_ip"] == "192.0.2.20"
    assert queue.normalized[0]["protocol"] == "UDP"
    assert queue.normalized[0]["bytes_sent"] == 80

    await mode._handle(struct.pack("!H", 4) + b"\x00" * 10, "172.16.0.9")
    assert queue.errors
    assert "unsupported netflow version 4" in queue.errors[-1]["error"]
    assert len(queue.raw) == 1
