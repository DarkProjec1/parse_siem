"""Parser tests: nginx/apache, CSV, NetFlow. No Redis or PostgreSQL."""

import socket
import struct
from datetime import datetime

import pytest

from mac.models import SourceType
from mac.parsers import (
    IPFIX_HEADER,
    V5_HEADER,
    V5_RECORD,
    V9_HEADER,
    NetFlowDecodeError,
    UnsupportedNetFlowVersion,
    chunk_csv_rows,
    decode_netflow,
    parse_access_log,
    parse_csv_payload,
)


NGINX_LINE = (
    '10.1.2.3 - - [03/Dec/2026:12:34:56 +0000] '
    '"GET /admin/panel HTTP/1.1" 404 321 "-" "curl/8.0.0"'
)
APACHE_LINE = (
    '127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] '
    '"GET /apache_pb.gif HTTP/1.0" 200 2326 '
    '"http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"'
)


def test_nginx_combined_log():
    event = parse_access_log(NGINX_LINE, SourceType.NGINX_ACCESS)
    assert event is not None
    assert event.src_ip == "10.1.2.3"
    assert event.method == "GET"
    assert event.uri == "/admin/panel"
    assert event.status_code == 404
    assert event.bytes_sent == 321
    assert event.user_agent == "curl/8.0.0"
    assert event.timestamp == datetime(2026, 12, 3, 12, 34, 56)


def test_apache_combined_uses_the_same_pattern():
    event = parse_access_log(APACHE_LINE, SourceType.APACHE_ACCESS)
    assert event is not None
    assert event.source_type == SourceType.APACHE_ACCESS
    assert event.src_ip == "127.0.0.1"
    assert event.method == "GET"
    assert event.uri == "/apache_pb.gif"
    assert event.status_code == 200
    assert event.bytes_sent == 2326
    assert "Mozilla" in event.user_agent


def test_bad_access_line_returns_none():
    assert parse_access_log("not a log line") is None


def test_csv_header_and_all_rows():
    lines = ["src_ip,timestamp,method,uri,status,user_agent,bytes"]
    for i in range(150):
        lines.append(
            f"203.0.113.{i % 200},2026-12-03 10:00:00,GET,/item/{i},{200 if i % 2 == 0 else 404},curl/8,{100 + i}"
        )
    events, errors = parse_csv_payload({"filename": "feed.csv", "content": "\n".join(lines)})
    assert errors == []
    assert len(events) == 150
    assert events[0].src_ip == "203.0.113.0"
    assert events[0].method == "GET"
    assert events[0].uri == "/item/0"
    assert events[0].status_code == 200
    assert events[0].user_agent == "curl/8"
    assert events[0].bytes_sent == 100
    assert events[0].timestamp == datetime(2026, 12, 3, 10, 0, 0)
    assert events[-1].uri == "/item/149"


def test_csv_bad_row_is_isolated():
    payload = {
        "filename": "mixed.csv",
        "header": ["ip", "status", "uri"],
        "rows": [
            ["198.51.100.10", "200", "/ok"],
            ["198.51.100.11", "nope", "/bad"],
            ["198.51.100.12", "503", "/also"],
        ],
    }
    events, errors = parse_csv_payload(payload)
    assert [event.src_ip for event in events] == ["198.51.100.10", "198.51.100.12"]
    assert len(errors) == 1
    assert errors[0][0] == 1


def test_csv_without_header_uses_first_column_and_is_not_capped():
    rows = "\n".join(f"192.0.2.{i % 250}" for i in range(120))
    events, errors = parse_csv_payload({"content": rows})
    assert errors == []
    assert len(events) == 120
    assert events[5].src_ip == "192.0.2.5"


def test_csv_chunks_do_not_swallow_the_header():
    rows = [["ip", "uri"]] + [[f"192.0.2.1", f"/p/{i}"] for i in range(250)]
    chunks = list(chunk_csv_rows(rows, chunk_size=200))
    assert len(chunks) == 2
    assert chunks[0]["header"] == ["ip", "uri"]
    assert len(chunks[0]["rows"]) == 200
    assert len(chunks[1]["rows"]) == 50
    assert chunks[0]["rows"][0] == ["192.0.2.1", "/p/0"]


def _v5_packet() -> bytes:
    assert V5_HEADER.size == 24
    assert V5_RECORD.size == 48
    unix_secs = 1_764_700_000
    header = V5_HEADER.pack(5, 1, 100, unix_secs, 0, 7, 0, 1, 0)
    src = struct.unpack("!I", socket.inet_aton("203.0.113.10"))[0]
    dst = struct.unpack("!I", socket.inet_aton("198.51.100.20"))[0]
    record = V5_RECORD.pack(
        src,
        dst,
        0,
        1,
        2,
        4,
        1500,
        0,
        0,
        54321,
        443,
        0,
        16,
        6,
        0,
        0,
        0,
        24,
        24,
        0,
    )
    return header + record


def test_netflow_v5_record_fields():
    decoded = decode_netflow(_v5_packet())
    assert decoded["version"] == 5
    assert decoded["decode"] == "v5"
    assert len(decoded["flows"]) == 1
    flow = decoded["flows"][0]
    assert flow["src_ip"] == "203.0.113.10"
    assert flow["dst_ip"] == "198.51.100.20"
    assert flow["src_port"] == 54321
    assert flow["dst_port"] == 443
    assert flow["protocol"] == "TCP"
    assert flow["bytes"] == 1500
    assert flow["packets"] == 4


def test_netflow_v9_and_ipfix_headers():
    v9 = decode_netflow(V9_HEADER.pack(9, 2, 5, 1_700_000_000, 3, 42))
    assert v9["version"] == 9
    assert v9["decode"] == "v9_header"
    assert v9["source_id"] == 42
    assert v9["flows"] == []

    ipfix = decode_netflow(IPFIX_HEADER.pack(10, 16, 1_700_000_100, 9, 77))
    assert ipfix["version"] == 10
    assert ipfix["decode"] == "ipfix_header"
    assert ipfix["observation_domain"] == 77
    assert ipfix["unix_secs"] == 1_700_000_100


def test_unknown_netflow_version_and_truncated_v5():
    with pytest.raises(UnsupportedNetFlowVersion) as exc:
        decode_netflow(struct.pack("!H", 7) + b"\x00" * 8)
    assert exc.value.version == 7

    header_only = V5_HEADER.pack(5, 1, 0, 1, 0, 0, 0, 0, 0)
    with pytest.raises(NetFlowDecodeError):
        decode_netflow(header_only)
