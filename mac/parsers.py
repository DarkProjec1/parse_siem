"""Pure parsers shared by the normalizer, collectors, and unit tests."""

from __future__ import annotations

import csv
import io
import re
import socket
import struct
from datetime import datetime
from typing import Iterable, Iterator, Optional

from mac.models import NormalizedEvent, SourceType

NGINX_REGEX = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+) [^"]*" '
    r'(?P<status>\d+) (?P<size>\S+) '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)

# NetFlow v5: 24-byte header + 48-byte records (network byte order).
V5_HEADER = struct.Struct("!HHIIIIBBH")
V5_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")
V9_HEADER = struct.Struct("!HHIIII")
IPFIX_HEADER = struct.Struct("!HHIII")

IP_PROTOCOLS = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
}

CSV_COLUMNS = {
    "ip": "src_ip",
    "src_ip": "src_ip",
    "source_ip": "src_ip",
    "client_ip": "src_ip",
    "client": "src_ip",
    "dst_ip": "dst_ip",
    "dest_ip": "dst_ip",
    "destination_ip": "dst_ip",
    "timestamp": "timestamp",
    "time": "timestamp",
    "datetime": "timestamp",
    "date": "timestamp",
    "method": "method",
    "http_method": "method",
    "uri": "uri",
    "url": "uri",
    "path": "uri",
    "request_uri": "uri",
    "status": "status_code",
    "status_code": "status_code",
    "code": "status_code",
    "user_agent": "user_agent",
    "useragent": "user_agent",
    "ua": "user_agent",
    "bytes": "bytes_sent",
    "bytes_sent": "bytes_sent",
    "size": "bytes_sent",
    "protocol": "protocol",
    "proto": "protocol",
    "src_port": "src_port",
    "source_port": "src_port",
    "dst_port": "dst_port",
    "dest_port": "dst_port",
    "destination_port": "dst_port",
}


class NetFlowDecodeError(Exception):
    """Packet is a known shape but cannot be decoded."""


class UnsupportedNetFlowVersion(NetFlowDecodeError):
    def __init__(self, version: int) -> None:
        self.version = version
        super().__init__(f"unsupported netflow version {version}")


def parse_access_log(
    line: str, source_type: SourceType = SourceType.NGINX_ACCESS
) -> Optional[NormalizedEvent]:
    """Nginx combined and Apache combined share this pattern."""
    match = NGINX_REGEX.match(line)
    if not match:
        return None
    try:
        timestamp = datetime.strptime(match.group("time").split()[0], "%d/%b/%Y:%H:%M:%S")
    except Exception:
        timestamp = datetime.utcnow()
    size = match.group("size")
    return NormalizedEvent(
        source_type=source_type,
        timestamp=timestamp,
        src_ip=match.group("ip"),
        method=match.group("method"),
        uri=match.group("uri"),
        status_code=int(match.group("status")),
        bytes_sent=int(size) if size.isdigit() else None,
        user_agent=match.group("ua"),
        raw_line=line,
    )


def _header_key(cell: str) -> str:
    token = cell.strip().lower().replace(" ", "_").replace("-", "_")
    return CSV_COLUMNS.get(token, token)


def looks_like_header(row: list[str]) -> bool:
    mapped = {_header_key(cell) for cell in row if cell.strip()}
    return "src_ip" in mapped


def parse_flexible_timestamp(value: str) -> datetime:
    text = (value or "").strip()
    if not text:
        return datetime.utcnow()
    if text.endswith("Z"):
        text = text[:-1]
    # Drop a trailing numeric timezone so strptime formats stay simple.
    base = text
    if " " in text and ("+" in text.split()[-1] or text.split()[-1].startswith("-")):
        base = text.rsplit(" ", 1)[0]
    elif "+" in text[10:]:
        base = text.split("+", 1)[0]
    for fmt in (
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S",
        "%Y-%m-%d",
        "%d.%m.%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(base.strip(), fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return datetime.utcnow()


def chunk_csv_rows(rows: Iterable[list[str]], chunk_size: int) -> Iterator[dict]:
    """Yield ``{header, rows}`` chunks. The header is not counted as data."""
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")
    iterator = iter(rows)
    try:
        first = next(iterator)
    except StopIteration:
        return
    header: Optional[list[str]] = None
    pending: list[list[str]] = []
    if looks_like_header(first):
        header = [cell.strip() for cell in first]
    elif any(cell.strip() for cell in first):
        pending.append(first)

    def _flush(batch: list[list[str]]) -> dict:
        return {"header": header, "rows": batch}

    for row in iterator:
        if not any(cell.strip() for cell in row):
            continue
        pending.append(row)
        if len(pending) >= chunk_size:
            yield _flush(pending)
            pending = []
    if pending:
        yield _flush(pending)


def _rows_to_events(
    header: Optional[list[str]],
    rows: list[list[str]],
    filename: Optional[str],
) -> tuple[list[NormalizedEvent], list[tuple[int, str]]]:
    events: list[NormalizedEvent] = []
    errors: list[tuple[int, str]] = []
    fields = [_header_key(cell) for cell in header] if header else None
    for index, row in enumerate(rows):
        if not any(cell.strip() for cell in row):
            continue
        try:
            events.append(_csv_row_event(fields, row, filename))
        except Exception as exc:
            errors.append((index, f"{exc}; row={row!r}"))
    return events, errors


def _csv_row_event(
    fields: Optional[list[str]], row: list[str], filename: Optional[str]
) -> NormalizedEvent:
    data: dict[str, str] = {}
    if fields:
        for key, value in zip(fields, row):
            if key and value.strip():
                data[key] = value.strip()
        for extra_i, value in enumerate(row[len(fields) :]):
            if value.strip():
                data[f"col_{len(fields) + extra_i}"] = value.strip()
    elif row and row[0].strip():
        data["src_ip"] = row[0].strip()

    status_code = None
    if "status_code" in data:
        status_code = int(data["status_code"])
    bytes_sent = None
    if "bytes_sent" in data and data["bytes_sent"].isdigit():
        bytes_sent = int(data["bytes_sent"])
    src_port = int(data["src_port"]) if "src_port" in data and data["src_port"].isdigit() else None
    dst_port = int(data["dst_port"]) if "dst_port" in data and data["dst_port"].isdigit() else None
    timestamp = parse_flexible_timestamp(data["timestamp"]) if "timestamp" in data else datetime.utcnow()
    known = {
        "src_ip",
        "dst_ip",
        "timestamp",
        "method",
        "uri",
        "status_code",
        "user_agent",
        "bytes_sent",
        "protocol",
        "src_port",
        "dst_port",
    }
    extra = {key: value for key, value in data.items() if key not in known}
    if filename:
        extra["filename"] = filename
    return NormalizedEvent(
        source_type=SourceType.CSV,
        timestamp=timestamp,
        src_ip=data.get("src_ip"),
        dst_ip=data.get("dst_ip"),
        method=data.get("method"),
        uri=data.get("uri"),
        status_code=status_code,
        bytes_sent=bytes_sent,
        user_agent=data.get("user_agent"),
        protocol=data.get("protocol"),
        src_port=src_port,
        dst_port=dst_port,
        raw_line=",".join(row),
        extra=extra,
    )


def parse_csv_payload(payload: dict) -> tuple[list[NormalizedEvent], list[tuple[int, str]]]:
    """Parse a chunk (``header`` + ``rows``) or a legacy ``content`` string.

    Every data row is parsed. A bad row is returned in the error list and does
    not drop the rest of the chunk.
    """
    filename = payload.get("filename")
    if "rows" in payload:
        header = payload.get("header")
        rows = payload.get("rows") or []
        return _rows_to_events(header, rows, filename)

    content = payload.get("content") or ""
    if not str(content).strip():
        return [], []
    reader = csv.reader(io.StringIO(content))
    events: list[NormalizedEvent] = []
    errors: list[tuple[int, str]] = []
    # One logical file: do not cap the row count. Streaming into Redis is the
    # collector's job (see chunk_csv_rows); this path still parses all of them.
    for chunk in chunk_csv_rows(reader, chunk_size=10**9):
        parsed, failed = _rows_to_events(chunk["header"], chunk["rows"], filename)
        events.extend(parsed)
        errors.extend(failed)
    return events, errors


def _proto_name(number: int) -> str:
    return IP_PROTOCOLS.get(number, str(number))


def decode_netflow(data: bytes) -> dict:
    """Decode NetFlow v5 records, or a minimal v9/IPFIX header.

    Unknown versions raise UnsupportedNetFlowVersion. Truncated known packets
    raise NetFlowDecodeError. The caller sends both to error_queue and continues.
    """
    if len(data) < 2:
        raise NetFlowDecodeError("packet shorter than version field")
    version = struct.unpack_from("!H", data, 0)[0]
    if version == 5:
        return _decode_v5(data)
    if version == 9:
        return _decode_v9(data)
    if version == 10:
        return _decode_ipfix(data)
    raise UnsupportedNetFlowVersion(version)


def _ipv4(number: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", number))


def _decode_v5(data: bytes) -> dict:
    if len(data) < V5_HEADER.size:
        raise NetFlowDecodeError("truncated netflow v5 header")
    (
        version,
        count,
        _uptime,
        unix_secs,
        _unix_nsecs,
        flow_sequence,
        _engine_type,
        engine_id,
        _sampling,
    ) = V5_HEADER.unpack_from(data, 0)
    flows: list[dict] = []
    offset = V5_HEADER.size
    for _ in range(count):
        if offset + V5_RECORD.size > len(data):
            break
        (
            src,
            dst,
            _nexthop,
            _input_if,
            _output_if,
            packets,
            octets,
            _first,
            _last,
            src_port,
            dst_port,
            _pad1,
            tcp_flags,
            protocol,
            _tos,
            _src_as,
            _dst_as,
            _src_mask,
            _dst_mask,
            _pad2,
        ) = V5_RECORD.unpack_from(data, offset)
        offset += V5_RECORD.size
        flows.append(
            {
                "src_ip": _ipv4(src),
                "dst_ip": _ipv4(dst),
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": _proto_name(protocol),
                "protocol_number": protocol,
                "bytes": octets,
                "packets": packets,
                "tcp_flags": tcp_flags,
            }
        )
    if count and not flows:
        raise NetFlowDecodeError("truncated netflow v5 records")
    return {
        "version": version,
        "count": count,
        "unix_secs": unix_secs,
        "flow_sequence": flow_sequence,
        "engine_id": engine_id,
        "flows": flows,
        "truncated": len(flows) != count,
        "decode": "v5",
    }


def _walk_flowsets(data: bytes, offset: int) -> list[dict]:
    flowsets: list[dict] = []
    while offset + 4 <= len(data):
        flowset_id, length = struct.unpack_from("!HH", data, offset)
        if length < 4 or offset + length > len(data):
            break
        kind = "template" if flowset_id in (0, 2) else "data" if flowset_id > 255 else "options"
        flowsets.append({"id": flowset_id, "length": length, "kind": kind})
        offset += length
    return flowsets


def _decode_v9(data: bytes) -> dict:
    if len(data) < V9_HEADER.size:
        raise NetFlowDecodeError("truncated netflow v9 header")
    version, count, _uptime, unix_secs, sequence, source_id = V9_HEADER.unpack_from(data, 0)
    return {
        "version": version,
        "count": count,
        "unix_secs": unix_secs,
        "sequence": sequence,
        "source_id": source_id,
        "flows": [],
        "flowsets": _walk_flowsets(data, V9_HEADER.size),
        "truncated": False,
        "decode": "v9_header",
    }


def _decode_ipfix(data: bytes) -> dict:
    if len(data) < IPFIX_HEADER.size:
        raise NetFlowDecodeError("truncated ipfix header")
    version, length, export_time, sequence, domain = IPFIX_HEADER.unpack_from(data, 0)
    return {
        "version": version,
        "length": length,
        "unix_secs": export_time,
        "sequence": sequence,
        "observation_domain": domain,
        "flows": [],
        "flowsets": _walk_flowsets(data, IPFIX_HEADER.size),
        "truncated": False,
        "decode": "ipfix_header",
    }
