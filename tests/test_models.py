"""Unit tests for domain models."""

from datetime import datetime

from mac.models import (
    EnrichedEvent,
    GeoInfo,
    NormalizedEvent,
    SourceType,
    UriMeta,
)


def test_normalized_event():
    ev = NormalizedEvent(
        source_type=SourceType.NGINX_ACCESS,
        timestamp=datetime.utcnow(),
        src_ip="192.168.1.1",
        method="GET",
        uri="/admin",
        status_code=404,
        user_agent="Mozilla/5.0",
    )
    assert ev.src_ip == "192.168.1.1"
    assert ev.status_code == 404


def test_enriched_event():
    norm = NormalizedEvent(
        source_type=SourceType.NGINX_ACCESS,
        timestamp=datetime.utcnow(),
        src_ip="8.8.8.8",
        method="GET",
        uri="/",
        status_code=200,
    )
    enriched = EnrichedEvent(
        **norm.model_dump(),
        geo=GeoInfo(country="US", city="Mountain View", lat=37.4, lng=-122.0),
        uri_meta=UriMeta(depth=0, is_admin_path=False),
    )
    assert enriched.geo.country == "US"
    assert enriched.uri_meta is not None
