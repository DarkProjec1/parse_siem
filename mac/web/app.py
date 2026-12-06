"""Local dashboard: pipeline status and the iasb_events table."""

from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterator

import redis.asyncio as redis
from aiohttp import web
from psycopg2.extras import RealDictCursor
from psycopg2.pool import ThreadedConnectionPool

from mac.config import get_settings
from mac.web.queries import event_filters

STATIC = Path(__file__).with_name("static")
PAGE = STATIC / "index.html"

COLUMNS = """
    id, source_type, timestamp, src_ip, dst_ip, method, uri, status_code,
    bytes_sent, user_agent, protocol, src_port, dst_port, geo, reputation,
    uri_meta, user_agent_info, extra, raw_line, enriched_at, created_at
"""


def _jsonable(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] in "{[":
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                return value
        return value
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    return value


def _row(record: dict) -> dict:
    return {key: _jsonable(value) for key, value in record.items()}


def create_app() -> web.Application:
    settings = get_settings()
    app = web.Application()
    app["settings"] = settings
    app["pool"] = ThreadedConnectionPool(
        minconn=1,
        maxconn=4,
        dsn=(
            f"host={settings.postgres_host} port={settings.postgres_port} "
            f"dbname={settings.postgres_db} user={settings.postgres_user} "
            f"password={settings.postgres_password}"
        ),
    )
    app.on_cleanup.append(_close)
    app.router.add_get("/", index)
    app.router.add_get("/api/overview", overview)
    app.router.add_get("/api/events", events)
    return app


async def _close(app: web.Application) -> None:
    app["pool"].closeall()
    client = app.get("redis")
    if client is not None:
        await client.aclose()


def index(_request: web.Request) -> web.Response:
    return web.Response(text=PAGE.read_text(encoding="utf-8"), content_type="text/html")


@contextmanager
def _pg(app: web.Application) -> Iterator[Any]:
    pool: ThreadedConnectionPool = app["pool"]
    conn = pool.getconn()
    try:
        conn.autocommit = True
        yield conn
    finally:
        pool.putconn(conn)


async def _redis(app: web.Application):
    client = app.get("redis")
    if client is None:
        settings = app["settings"]
        client = redis.from_url(settings.redis_url, encoding="utf-8", decode_responses=True)
        app["redis"] = client
    return client


async def overview(request: web.Request) -> web.Response:
    settings = request.app["settings"]
    payload: dict[str, Any] = {
        "postgres_ok": False,
        "redis_ok": False,
        "total": 0,
        "latest": None,
        "sources": [],
        "queues": {},
    }
    try:
        with _pg(request.app) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT count(*) AS total, max(timestamp) AS latest FROM iasb_events")
            summary = cur.fetchone()
            payload["total"] = int(summary["total"])
            payload["latest"] = _jsonable(summary["latest"])
            cur.execute(
                """
                SELECT source_type, count(*) AS n
                FROM iasb_events
                GROUP BY source_type
                ORDER BY n DESC
                """
            )
            payload["sources"] = [
                {"source_type": row["source_type"], "count": int(row["n"])}
                for row in cur.fetchall()
            ]
        payload["postgres_ok"] = True
    except Exception as exc:
        payload["postgres_error"] = str(exc)

    try:
        client = await _redis(request.app)
        names = [
            settings.queue_raw,
            settings.queue_normalized,
            settings.queue_enriched,
            settings.queue_error,
        ]
        for name in names:
            payload["queues"][name] = int(await client.llen(name))
        payload["redis_ok"] = bool(await client.ping())
    except Exception as exc:
        payload["redis_error"] = str(exc)
        request.app.pop("redis", None)
    return web.json_response(payload)


async def events(request: web.Request) -> web.Response:
    try:
        limit = int(request.query.get("limit", "50"))
        offset = int(request.query.get("offset", "0"))
    except ValueError:
        raise web.HTTPBadRequest(text="limit and offset must be integers")
    where, params, limit, offset = event_filters(
        request.query.get("q"),
        request.query.get("source"),
        limit,
        offset,
    )
    try:
        with _pg(request.app) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(f"SELECT count(*) AS total FROM iasb_events {where}", params)
            total = int(cur.fetchone()["total"])
            cur.execute(
                f"""
                SELECT {COLUMNS}
                FROM iasb_events
                {where}
                ORDER BY timestamp DESC, id DESC
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            )
            rows = [_row(dict(row)) for row in cur.fetchall()]
    except Exception as exc:
        return web.json_response({"error": str(exc), "total": 0, "rows": []}, status=503)
    return web.json_response({"total": total, "limit": limit, "offset": offset, "rows": rows})


def main() -> None:
    settings = get_settings()
    web.run_app(create_app(), host="0.0.0.0", port=8080, print=lambda msg: print(msg))
