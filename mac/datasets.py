"""Map public research datasets into the same NormalizedEvent the log pipeline uses.

The table stays raw_logs. The dataset name and the attack label live in extra,
so the diploma core can tell threats apart without a new table.
"""

from __future__ import annotations

import csv
import re
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator, Optional

from mac.models import NormalizedEvent, ReputationInfo, SourceType
from mac.parsers import IP_PROTOCOLS, parse_access_log

DATASETS = (
    "biblio-us17",
    "cic-ids2017",
    "cse-cic-ids2018",
    "unsw-nb15",
    "loghub",
)

# What each source can and cannot give the diploma core.
DATASET_NOTES = {
    "biblio-us17": "HTTP method, URI, status and size. No client IP. Label comes from the CLEAN or ATTACK file.",
    "cic-ids2017": "Labeled network flows (IPs, ports, protocol, bytes). Not an HTTP access log.",
    "cse-cic-ids2018": "Labeled flows. Many files have destination port and protocol, not a source IP.",
    "unsw-nb15": "Labeled network events. The training partition has no IP addresses; the full CSV does.",
    "loghub": "Text logs for load. Not labeled as HTTP attacks.",
}

BENIGN_LABELS = {"benign", "normal", "clean", "0", "none", "-"}
TEXT_SUFFIXES = {".log", ".txt", ".raw"}
TABLE_SUFFIXES = {".csv", ".tsv"}

BIBLIO_LINE = re.compile(
    r"^\[(?P<rid>\d{2}-\d{2}-[A-Za-z]\d+)\]\s+"
    r"(?P<method>[A-Z]+)\s+"
    r"(?P<uri>\S+)\s+"
    r"(?P<protocol>HTTP/\d(?:\.\d)?)"
    r"\"?\s+(?P<status>\d+)\s+(?P<size>\d+)\s*$"
)

TIMESTAMP_FORMATS = (
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%d/%b/%Y:%H:%M:%S",
)


def header_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


def dataset_from_path(path: Path) -> Optional[str]:
    parts = {part.lower() for part in path.parts}
    for name in DATASETS:
        if name in parts:
            return name
    return None


def label_hint_from_path(path: Path) -> Optional[str]:
    parts = {part.lower() for part in path.parts}
    name = path.name.lower()
    if "attack" in parts or "attack" in name:
        return "attack"
    if "clean" in parts or "normal" in parts or "benign" in name:
        return "normal"
    return None


def classify_label(raw: Optional[str], hint: Optional[str] = None) -> tuple[str, str]:
    """Return (attack_label, attack_name). attack_label is normal, attack, or unknown."""
    name = (raw or "").strip()
    token = name.lower()
    if token in BENIGN_LABELS:
        return "normal", name or "normal"
    if name:
        return "attack", name
    if hint in ("normal", "attack"):
        return hint, hint
    return "unknown", ""


def _parse_timestamp(value: Optional[str], fallback: datetime) -> datetime:
    text = (value or "").strip()
    if not text:
        return fallback
    if text.isdigit():
        try:
            return datetime.utcfromtimestamp(int(text))
        except (OverflowError, OSError, ValueError):
            return fallback
    iso = re.match(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})", text)
    if iso:
        year, month, day, hour, minute, second = iso.groups()
        try:
            return datetime(int(year), int(month), int(day), int(hour), int(minute), int(second))
        except ValueError:
            return fallback
    slash = re.match(
        r"(\d{1,2})/(\d{1,2})/(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?",
        text,
    )
    if slash:
        first, second, year, hour, minute, sec = slash.groups()
        # CIC-IDS2017 writes day/month. Try that before month/day.
        for day, month in ((first, second), (second, first)):
            try:
                return datetime(
                    int(year),
                    int(month),
                    int(day),
                    int(hour or 0),
                    int(minute or 0),
                    int(sec or 0),
                )
            except ValueError:
                continue
    for fmt in TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(text[:26], fmt)
        except ValueError:
            continue
    return fallback


def _biblio_timestamp(rid: str) -> datetime:
    month, day, _rest = rid.split("-", 2)
    try:
        return datetime(2017, int(month), int(day))
    except ValueError:
        return datetime(2017, 1, 1)


def _int_or_none(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    try:
        return int(float(text))
    except ValueError:
        return None


def _protocol(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    if text.isdigit():
        return IP_PROTOCOLS.get(int(text), text)
    return text.upper() if len(text) <= 12 else text[:12]


def _first(row: dict[str, str], *keys: str) -> Optional[str]:
    for key in keys:
        value = row.get(key)
        if value is not None and str(value).strip() not in ("", "-"):
            return str(value).strip()
    return None


def identify_table(headers: Iterable[str], hinted: Optional[str]) -> str:
    keys = {header_key(header) for header in headers}
    if hinted in ("unsw-nb15", "cic-ids2017", "cse-cic-ids2018", "biblio-us17"):
        return hinted
    if "attack_cat" in keys or "srcip" in keys:
        return "unsw-nb15"
    if "flow_id" in keys or "source_ip" in keys:
        return "cic-ids2017"
    if "dst_port" in keys and "label" in keys:
        return "cse-cic-ids2018"
    return hinted or "loghub"


def event_from_table_row(
    dataset: str,
    row: dict[str, str],
    filename: str,
    hint: Optional[str],
) -> NormalizedEvent:
    keyed = {header_key(key): value for key, value in row.items()}
    label_raw = _first(keyed, "label", "attack_cat")
    # UNSW puts the class in attack_cat and 0/1 in label. Prefer the class name.
    if dataset == "unsw-nb15":
        label_raw = _first(keyed, "attack_cat") or label_raw
    attack_label, attack_name = classify_label(label_raw, hint)
    src_ip = _first(keyed, "source_ip", "src_ip", "srcip")
    dst_ip = _first(keyed, "destination_ip", "dst_ip", "dstip")
    timestamp = _parse_timestamp(_first(keyed, "timestamp", "stime", "time"), datetime(2017, 7, 3))
    bytes_sent = _int_or_none(
        _first(
            keyed,
            "sbytes",
            "total_length_of_fwd_packets",
            "totlen_fwd_pkts",
            "tot_len_fwd_pkts",
        )
    )
    return NormalizedEvent(
        source_type=SourceType.DATASET,
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=_protocol(_first(keyed, "protocol", "proto")),
        src_port=_int_or_none(_first(keyed, "source_port", "src_port", "sport")),
        dst_port=_int_or_none(_first(keyed, "destination_port", "dst_port", "dsport", "dport")),
        bytes_sent=bytes_sent,
        extra={
            "dataset": dataset,
            "attack_label": attack_label,
            "attack_name": attack_name,
            "filename": filename,
            "note": DATASET_NOTES.get(dataset, ""),
        },
    )


def event_from_biblio_line(line: str, filename: str, hint: Optional[str]) -> Optional[NormalizedEvent]:
    match = BIBLIO_LINE.match(line.strip())
    if not match:
        return None
    attack_label, attack_name = classify_label(None, hint)
    return NormalizedEvent(
        source_type=SourceType.DATASET,
        timestamp=_biblio_timestamp(match.group("rid")),
        method=match.group("method"),
        uri=match.group("uri"),
        protocol=match.group("protocol"),
        status_code=int(match.group("status")),
        bytes_sent=int(match.group("size")),
        raw_line=line.strip(),
        extra={
            "dataset": "biblio-us17",
            "attack_label": attack_label,
            "attack_name": attack_name or attack_label,
            "rid": match.group("rid"),
            "filename": filename,
            "note": DATASET_NOTES["biblio-us17"],
        },
    )


def event_from_text_line(
    dataset: str,
    line: str,
    filename: str,
    hint: Optional[str],
) -> Optional[NormalizedEvent]:
    text = line.strip()
    if not text:
        return None
    if dataset == "biblio-us17":
        parsed = event_from_biblio_line(text, filename, hint)
        if parsed:
            return parsed
    access = parse_access_log(text, SourceType.DATASET)
    attack_label, attack_name = classify_label(None, hint)
    if access:
        access.extra = {
            "dataset": dataset,
            "attack_label": attack_label,
            "attack_name": attack_name,
            "filename": filename,
            "note": DATASET_NOTES.get(dataset, ""),
        }
        return access
    return NormalizedEvent(
        source_type=SourceType.DATASET,
        timestamp=datetime.utcnow(),
        raw_line=text[:2000],
        extra={
            "dataset": dataset,
            "attack_label": "unknown",
            "attack_name": "",
            "filename": filename,
            "note": DATASET_NOTES.get(dataset, DATASET_NOTES["loghub"]),
        },
    )


def _open_text(path: Path):
    try:
        return path.open("r", encoding="utf-8-sig", newline="")
    except UnicodeDecodeError:
        return path.open("r", encoding="latin-1", newline="")


def iter_file_events(path: Path, dataset: Optional[str] = None, max_rows: int = 0) -> Iterator[NormalizedEvent]:
    """Yield events from one dataset file. max_rows <= 0 means no cap."""
    chosen = dataset or dataset_from_path(path) or "loghub"
    hint = label_hint_from_path(path)
    produced = 0
    suffix = path.suffix.lower()
    if suffix in TABLE_SUFFIXES:
        delimiter = "\t" if suffix == ".tsv" else ","
        with _open_text(path) as handle:
            sample = handle.read(4096)
            handle.seek(0)
            if "\t" in sample.splitlines()[0] if sample else False:
                delimiter = "\t"
            reader = csv.DictReader(handle, delimiter=delimiter)
            if not reader.fieldnames:
                return
            chosen = identify_table(reader.fieldnames, chosen if chosen in DATASETS else None)
            for row in reader:
                if max_rows > 0 and produced >= max_rows:
                    return
                yield event_from_table_row(chosen, row, path.name, hint)
                produced += 1
        return
    with _open_text(path) as handle:
        for line in handle:
            if max_rows > 0 and produced >= max_rows:
                return
            event = event_from_text_line(chosen, line, path.name, hint)
            if event is None:
                continue
            yield event
            produced += 1


def chunk_events(events: Iterable[NormalizedEvent], size: int) -> Iterator[list[dict]]:
    batch: list[dict] = []
    for event in events:
        batch.append(event.model_dump(mode="json"))
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def normalize_dataset_chunk(payload: dict) -> list[NormalizedEvent]:
    """Rebuild events the collector already mapped, so the normalizer stays the gate."""
    events: list[NormalizedEvent] = []
    for item in payload.get("events") or []:
        if isinstance(item, dict):
            events.append(NormalizedEvent(**item))
    return events


def apply_dataset_label(reputation: ReputationInfo, extra: Optional[dict]) -> ReputationInfo:
    """A labeled attack stays visible even when the IP is absent from the TI cache."""
    data = extra or {}
    if data.get("attack_label") != "attack":
        return reputation
    name = str(data.get("attack_name") or "").strip()
    dataset = str(data.get("dataset") or "").strip()
    tags = list(reputation.tags)
    sources = list(reputation.sources)
    if name and name not in tags:
        tags.append(name)
    if dataset and dataset not in sources:
        sources.append(dataset)
    return reputation.model_copy(
        update={
            "is_malicious": True,
            "threat_score": max(reputation.threat_score, 80.0),
            "tags": tags,
            "sources": sources,
        }
    )
