"""Parsers for the five research datasets used to seed the diploma database."""

from pathlib import Path

from mac.datasets import (
    apply_dataset_label,
    event_from_table_row,
    iter_file_events,
    normalize_dataset_chunk,
)
from mac.models import ReputationInfo


def test_biblio_attack_line_has_http_fields_and_no_ip(tmp_path: Path):
    folder = tmp_path / "biblio-us17" / "ATTACK"
    folder.mkdir(parents=True)
    path = folder / "02-18.txt"
    path.write_text(
        "[02-18-A001234]\tGET\t/2003/padron.html\tHTTP/1.1\t200\t11800\n",
        encoding="utf-8",
    )
    event = next(iter_file_events(path))
    assert event.method == "GET"
    assert event.uri == "/2003/padron.html"
    assert event.status_code == 200
    assert event.bytes_sent == 11800
    assert event.src_ip is None
    assert event.extra["dataset"] == "biblio-us17"
    assert event.extra["attack_label"] == "attack"
    assert event.timestamp.year == 2017
    assert event.timestamp.month == 2
    assert event.timestamp.day == 18


def test_cic2017_flow_keeps_attack_name():
    event = event_from_table_row(
        "cic-ids2017",
        {
            "Source IP": "192.168.10.5",
            "Destination IP": "192.168.10.50",
            "Source Port": "1234",
            "Destination Port": "80",
            "Protocol": "6",
            "Timestamp": "03/07/2017 08:55:58",
            "Total Length of Fwd Packets": "100",
            "Label": "DDoS",
        },
        "friday.csv",
        None,
    )
    assert event.src_ip == "192.168.10.5"
    assert event.dst_port == 80
    assert event.protocol == "TCP"
    assert event.bytes_sent == 100
    assert event.extra["attack_label"] == "attack"
    assert event.extra["attack_name"] == "DDoS"
    assert event.timestamp == event.timestamp.replace(day=3, month=7)


def test_cic2018_benign_flow_may_have_no_source_ip():
    event = event_from_table_row(
        "cse-cic-ids2018",
        {
            "Dst Port": "80",
            "Protocol": "6",
            "Timestamp": "2018-02-16 10:00:00",
            "Label": "Benign",
        },
        "friday.csv",
        None,
    )
    assert event.src_ip is None
    assert event.dst_port == 80
    assert event.extra["dataset"] == "cse-cic-ids2018"
    assert event.extra["attack_label"] == "normal"


def test_unsw_training_row_without_addresses():
    event = event_from_table_row(
        "unsw-nb15",
        {"proto": "tcp", "sbytes": "530", "attack_cat": "Exploits", "label": "1"},
        "UNSW_NB15_training-set.csv",
        None,
    )
    assert event.src_ip is None
    assert event.protocol == "TCP"
    assert event.bytes_sent == 530
    assert event.extra["attack_label"] == "attack"
    assert event.extra["attack_name"] == "Exploits"


def test_unsw_full_row_with_addresses():
    event = event_from_table_row(
        "unsw-nb15",
        {
            "srcip": "10.40.182.3",
            "dstip": "149.171.126.18",
            "sport": "1234",
            "dsport": "80",
            "proto": "tcp",
            "attack_cat": "Normal",
            "label": "0",
        },
        "UNSW-NB15_1.csv",
        None,
    )
    assert event.src_ip == "10.40.182.3"
    assert event.dst_ip == "149.171.126.18"
    assert event.extra["attack_label"] == "normal"


def test_loghub_text_is_unlabeled(tmp_path: Path):
    path = tmp_path / "loghub" / "Apache_2k.log"
    path.parent.mkdir()
    path.write_text("[Sun Dec 04 04:47:44 2005] [notice] workerEnv.init() ok\n", encoding="utf-8")
    event = next(iter_file_events(path))
    assert event.extra["dataset"] == "loghub"
    assert event.extra["attack_label"] == "unknown"
    assert "workerEnv" in event.raw_line


def test_csv_file_is_sniffed_as_cic(tmp_path: Path):
    path = tmp_path / "sample.csv"
    path.write_text(
        "Flow ID,Source IP,Destination IP,Source Port,Destination Port,Protocol,Timestamp,Label\n"
        "1,10.0.0.8,10.0.0.9,4444,22,6,03/07/2017 09:00:00,SSH-Patator\n",
        encoding="utf-8",
    )
    event = next(iter_file_events(path, max_rows=1))
    assert event.extra["dataset"] == "cic-ids2017"
    assert event.extra["attack_name"] == "SSH-Patator"


def test_chunk_roundtrip_and_malicious_flag():
    event = event_from_table_row(
        "cic-ids2017",
        {
            "Source IP": "203.0.113.8",
            "Destination IP": "203.0.113.9",
            "Protocol": "6",
            "Label": "PortScan",
        },
        "scan.csv",
        None,
    )
    restored = normalize_dataset_chunk({"events": [event.model_dump(mode="json")]})
    assert restored[0].extra["attack_name"] == "PortScan"
    reputation = apply_dataset_label(ReputationInfo(), restored[0].extra)
    assert reputation.is_malicious is True
    assert "PortScan" in reputation.tags
    assert "cic-ids2017" in reputation.sources
