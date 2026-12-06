"""Threat-intel parsing with a fake HTTP session. Does not call OTX or AbuseIPDB."""

import json

import pytest

from mac.agents.modes import ti as ti_mod
from mac.agents.modes.ti import ThreatIntelMode, merge_indicators


class _Response:
    def __init__(self, status: int, payload: dict) -> None:
        self.status = status
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def json(self):
        return self._payload

    async def text(self):
        return json.dumps(self._payload)


class _Session:
    def __init__(self, status: int, payload: dict) -> None:
        self.status = status
        self.payload = payload
        self.urls: list[str] = []

    def get(self, url, **kwargs):
        self.urls.append(url)
        return _Response(self.status, self.payload)


class _ExplodingSession:
    def get(self, url, **kwargs):
        raise AssertionError(f"HTTP should not be called, got {url}")


def test_merge_indicators_keeps_the_stronger_score():
    merged = merge_indicators(
        [
            {
                "ip": "203.0.113.5",
                "source": "otx",
                "tags": ["malware"],
                "threat_score": 80,
                "is_malicious": True,
            },
            {
                "ip": "203.0.113.5",
                "source": "abuseipdb",
                "tags": ["US"],
                "threat_score": 40,
                "is_malicious": False,
            },
        ]
    )
    record = merged["203.0.113.5"]
    assert record["is_malicious"] is True
    assert record["threat_score"] == 80
    assert record["sources"] == ["otx", "abuseipdb"]
    assert record["tags"] == ["malware", "US"]


async def test_skip_without_keys_does_not_invent_indicators(monkeypatch):
    monkeypatch.setattr(ti_mod.settings, "otx_api_key", None)
    monkeypatch.setattr(ti_mod.settings, "abuseipdb_api_key", None)
    mode = ThreatIntelMode(queue=None)
    assert await mode._fetch_otx(_ExplodingSession()) == []
    assert await mode._fetch_abuseipdb(_ExplodingSession()) == []


async def test_otx_parses_ipv4_indicators(monkeypatch):
    monkeypatch.setattr(ti_mod.settings, "otx_api_key", "test-key")
    monkeypatch.setattr(ti_mod.settings, "ti_otx_max_pages", 1)
    session = _Session(
        200,
        {
            "results": [
                {
                    "name": "demo pulse",
                    "tags": ["botnet"],
                    "indicators": [
                        {"type": "IPv4", "indicator": "198.51.100.50"},
                        {"type": "domain", "indicator": "example.test"},
                    ],
                }
            ],
            "next": None,
        },
    )
    mode = ThreatIntelMode(queue=None)
    found = await mode._fetch_otx(session)
    assert found is not None
    assert len(found) == 1
    assert found[0]["ip"] == "198.51.100.50"
    assert found[0]["source"] == "otx"
    assert found[0]["is_malicious"] is True
    assert "botnet" in found[0]["tags"]
    assert session.urls == [ti_mod.OTX_SUBSCRIBED_URL]


async def test_abuseipdb_blacklist(monkeypatch):
    monkeypatch.setattr(ti_mod.settings, "abuseipdb_api_key", "test-key")
    monkeypatch.setattr(ti_mod.settings, "abuseipdb_confidence_min", 90)
    monkeypatch.setattr(ti_mod.settings, "abuseipdb_limit", 10)
    session = _Session(
        200,
        {"data": [{"ipAddress": "203.0.113.77", "abuseConfidenceScore": 100, "countryCode": "DE"}]},
    )
    mode = ThreatIntelMode(queue=None)
    found = await mode._fetch_abuseipdb(session)
    assert found is not None
    assert found[0]["ip"] == "203.0.113.77"
    assert found[0]["source"] == "abuseipdb"
    assert found[0]["threat_score"] == 100
    assert found[0]["is_malicious"] is True


async def test_http_failure_returns_none_and_does_not_fabricate(monkeypatch):
    monkeypatch.setattr(ti_mod.settings, "otx_api_key", "test-key")
    session = _Session(503, {"error": "unavailable"})
    mode = ThreatIntelMode(queue=None)
    assert await mode._fetch_otx(session) is None


async def test_collect_without_keys_pushes_nothing(monkeypatch):
    monkeypatch.setattr(ti_mod.settings, "otx_api_key", None)
    monkeypatch.setattr(ti_mod.settings, "abuseipdb_api_key", None)

    class _Queue:
        def __init__(self) -> None:
            self.raw = []

        async def push_raw(self, event) -> None:
            self.raw.append(event)

    queue = _Queue()
    await ThreatIntelMode(queue)._collect()
    assert queue.raw == []
