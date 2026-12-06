"""Enricher field tests and reputation lookup against a fake Redis hash."""

import json

from mac.agents.enricher import EnricherAgent
from mac.config import get_settings


class _Cache:
    def __init__(self, rows: dict[str, str]) -> None:
        self.rows = rows
        self.calls: list[tuple[str, str]] = []

    async def hget(self, key: str, field: str) -> str | None:
        self.calls.append((key, field))
        return self.rows.get(field)


def test_uri_metadata():
    agent = EnricherAgent()
    meta = agent._uri("/wp-admin/index.php?x=1&y=2")
    assert meta is not None
    assert meta.is_admin_path is True
    assert meta.extension == "php"
    assert meta.depth == 2
    assert meta.query_params == {"x": "1", "y": "2"}


def test_user_agent_parser():
    agent = EnricherAgent()
    bot = agent._ua("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
    assert bot is not None
    assert bot.is_bot is True
    assert bot.raw.startswith("Mozilla")

    browser = agent._ua(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
    assert browser is not None
    assert browser.is_bot is False
    assert browser.browser
    assert "Windows" in (browser.os or "")


async def test_reputation_comes_from_cache_not_a_local_dict():
    agent = EnricherAgent()
    payload = {
        "is_malicious": True,
        "threat_score": 92.5,
        "sources": ["otx", "abuseipdb"],
        "tags": ["c2"],
    }
    agent.queue = _Cache({"203.0.113.8": json.dumps(payload)})
    found = await agent._reputation("203.0.113.8")
    missing = await agent._reputation("198.51.100.9")
    assert found.is_malicious is True
    assert found.threat_score == 92.5
    assert found.sources == ["otx", "abuseipdb"]
    assert found.tags == ["c2"]
    assert missing.is_malicious is False
    assert missing.threat_score == 0
    assert agent.queue.calls[0] == (get_settings().ti_cache_key, "203.0.113.8")
