"""Local JSONL buffer when PostgreSQL rejects a batch."""

from datetime import datetime

from mac.agents.persistence import PersistenceAgent
from mac.models import EnrichedEvent, SourceType


def _event(ip: str = "203.0.113.10") -> EnrichedEvent:
    return EnrichedEvent(
        source_type=SourceType.NGINX_ACCESS,
        timestamp=datetime(2026, 12, 3, 12, 0, 0),
        src_ip=ip,
        method="GET",
        uri="/",
        status_code=200,
        bytes_sent=42,
    )


class _Boom:
    def add(self, _obj) -> None:
        return None

    def commit(self) -> None:
        raise RuntimeError("db down")

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        return None


class _Store:
    def __init__(self, sink: list) -> None:
        self.sink = sink

    def add(self, obj) -> None:
        self.sink.append(obj)

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        return None


def test_failed_db_write_spills_jsonl_and_can_drain(tmp_path):
    agent = PersistenceAgent()
    agent.buffer_dir = tmp_path
    agent.Session = lambda: _Boom()
    batch = [_event("203.0.113.10"), _event("203.0.113.11")]

    assert agent._persist_batch(batch) is True
    files = list(tmp_path.glob("batch-*.jsonl"))
    assert len(files) == 1
    assert files[0].read_text(encoding="utf-8").count("\n") == 2

    stored: list = []
    agent.Session = lambda: _Store(stored)
    drained = agent._drain_buffer()
    assert drained == 2
    assert [row.src_ip for row in stored] == ["203.0.113.10", "203.0.113.11"]
    assert list(tmp_path.glob("batch-*.jsonl")) == []


def test_batch_stays_in_memory_when_buffer_cannot_be_written(tmp_path):
    blocked = tmp_path / "not-a-directory"
    blocked.write_text("x", encoding="utf-8")
    agent = PersistenceAgent()
    agent.buffer_dir = blocked
    agent.Session = lambda: _Boom()
    batch = [_event()]

    assert agent._persist_batch(batch) is False
    assert batch[0].src_ip == "203.0.113.10"
