"""Read-only queries for the dashboard. Parameters stay bound, never interpolated."""

from __future__ import annotations

from typing import Any, Optional


def event_filters(
    q: Optional[str],
    source: Optional[str],
    limit: int,
    offset: int,
) -> tuple[str, list[Any], int, int]:
    clauses: list[str] = []
    params: list[Any] = []
    text = (q or "").strip()
    if text:
        like = f"%{text}%"
        clauses.append(
            "("
            "COALESCE(src_ip, '') ILIKE %s OR "
            "COALESCE(dst_ip, '') ILIKE %s OR "
            "COALESCE(uri, '') ILIKE %s OR "
            "COALESCE(method, '') ILIKE %s OR "
            "COALESCE(user_agent, '') ILIKE %s OR "
            "COALESCE(source_type, '') ILIKE %s OR "
            "COALESCE(extra::text, '') ILIKE %s"
            ")"
        )
        params.extend([like, like, like, like, like, like, like])
    src = (source or "").strip()
    if src:
        clauses.append("source_type = %s")
        params.append(src)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = min(max(int(limit), 1), 200)
    safe_offset = max(int(offset), 0)
    return where, params, safe_limit, safe_offset
