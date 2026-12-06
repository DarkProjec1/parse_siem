"""Download a bounded sample of the public datasets into data/datasets.

Biblio-US17 is published on request, so this script only creates its folder.
CIC and CSE files are streamed and cut after DATASET_MAX_ROWS data lines.
"""

from __future__ import annotations

import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "data" / "datasets"
MAX_ROWS = 8000

SOURCES = [
    (
        "unsw-nb15",
        "UNSW_NB15_training-set.csv",
        "https://raw.githubusercontent.com/stijnhuysman/DissertationData/main/UNSW_NB15_training-set.csv",
    ),
    (
        "loghub",
        "Apache_2k.log",
        "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log",
    ),
    (
        "loghub",
        "Linux_2k.log",
        "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log",
    ),
    (
        "loghub",
        "OpenSSH_2k.log",
        "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
    ),
    (
        "cic-ids2017",
        "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "https://raw.githubusercontent.com/nshomron/CICIDS2017/master/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    ),
    (
        "cse-cic-ids2018",
        "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv",
        "https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv",
    ),
]


def _download(url: str, dest: Path, cap: int) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "mac-dataset-fetch"})
    with urllib.request.urlopen(request, timeout=120) as response:
        dest.parent.mkdir(parents=True, exist_ok=True)
        temporary = dest.with_suffix(dest.suffix + ".part")
        rows = 0
        with temporary.open("w", encoding="utf-8", newline="") as handle:
            for raw in response:
                line = raw.decode("utf-8", errors="replace")
                handle.write(line)
                if line.strip():
                    rows += 1
                if rows > cap:
                    break
        temporary.replace(dest)
    print(f"saved {dest.relative_to(ROOT)} ({rows} lines)")


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    (DEST / "biblio-us17").mkdir(parents=True, exist_ok=True)
    note = DEST / "biblio-us17" / "PLACE_FILES_HERE.md"
    if not note.exists():
        note.write_text(
            "Biblio-US17 is distributed on request:\n"
            "https://idus.us.es/handle/11441/148254\n"
            "Put CLEAN and ATTACK text files in this folder.\n"
            "Each line is: [MM-DD-A000001] METHOD URI HTTP/1.1 STATUS SIZE\n",
            encoding="utf-8",
        )
        print("biblio-us17: no public dump; folder is ready for the files from idus.us.es")
    for dataset, name, url in SOURCES:
        dest = DEST / dataset / name
        if dest.exists() and dest.stat().st_size > 0:
            print(f"keep {dest.relative_to(ROOT)}")
            continue
        try:
            _download(url, dest, MAX_ROWS if dest.suffix == ".csv" else 100000)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"skip {dataset}/{name}: {exc}")
            part = dest.with_suffix(dest.suffix + ".part")
            part.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
