#!/usr/bin/env python3
"""Generate synthetic Nginx access logs for load testing."""

import argparse
import random
import time
from datetime import datetime, timezone
from pathlib import Path

IPS = [
    "192.168.1.10", "10.0.0.5", "172.16.0.20",
    "8.8.8.8", "1.1.1.1", "185.220.101.1",
    "45.33.32.156", "91.121.89.12",
]
METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD"]
URIS = [
    "/", "/index.html", "/api/v1/users", "/admin", "/wp-admin",
    "/login", "/static/css/main.css", "/api/login", "/.env",
    "/phpmyadmin", "/robots.txt", "/favicon.ico",
]
STATUSES = [200, 200, 200, 301, 302, 403, 404, 500, 502]
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/17.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "curl/7.88.1",
    "python-requests/2.31.0",
]


def gen_line() -> str:
    ip = random.choice(IPS)
    now = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    method = random.choice(METHODS)
    uri = random.choice(URIS)
    status = random.choice(STATUSES)
    size = random.randint(100, 50000)
    ua = random.choice(UAS)
    return f'{ip} - - [{now}] "{method} {uri} HTTP/1.1" {status} {size} "-" "{ua}"'


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", default="./data/logs/access.log")
    parser.add_argument("--rate", type=int, default=100, help="events per second")
    parser.add_argument("--count", type=int, default=0, help="0 = infinite")
    args = parser.parse_args()

    path = Path(args.file)
    path.parent.mkdir(parents=True, exist_ok=True)
    delay = 1.0 / args.rate if args.rate > 0 else 0
    written = 0

    print(f"Writing to {path} at ~{args.rate} events/sec")
    with open(path, "a", encoding="utf-8") as f:
        try:
            while args.count == 0 or written < args.count:
                f.write(gen_line() + "\n")
                f.flush()
                written += 1
                if written % 1000 == 0:
                    print(f"Written {written} lines...")
                time.sleep(delay)
        except KeyboardInterrupt:
            print(f"\nStopped. Total: {written}")


if __name__ == "__main__":
    main()
