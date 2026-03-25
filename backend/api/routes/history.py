import sqlite3

from fastapi import APIRouter, Query
from loguru import logger
from typing import Optional

from backend.models.db import clear_history

router = APIRouter(prefix="/api", tags=["history"])


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect("phishguard.db")
    conn.row_factory = sqlite3.Row
    return conn


@router.get("/history")
async def get_history(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    verdict: Optional[str] = Query(None),
    input_type: Optional[str] = Query(None),
):
    try:
        conn = _connect()
        cur = conn.cursor()

        filters = []
        args = []
        if verdict:
            filters.append("verdict = ?")
            args.append(verdict)
        if input_type:
            filters.append("input_type = ?")
            args.append(input_type)

        where = f"WHERE {' AND '.join(filters)}" if filters else ""

        cur.execute(f"SELECT COUNT(*) AS c FROM scans {where}", args)
        total = int(cur.fetchone()["c"])

        offset = (page - 1) * limit
        cur.execute(
            f"SELECT scan_id, input_text, input_type, verdict, confidence, response_ms, created_at "
            f"FROM scans {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            [*args, limit, offset],
        )
        rows = cur.fetchall()

        items = [
            {
                "scan_id": r["scan_id"],
                "input": r["input_text"],
                "input_type": r["input_type"],
                "verdict": r["verdict"],
                "confidence": float(r["confidence"]),
                "response_ms": int(r["response_ms"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

        conn.close()
        return {"page": page, "limit": limit, "total": total, "items": items}
    except Exception as exc:
        logger.warning(f"history fallback: {exc}")
        return {"page": page, "limit": limit, "total": 0, "items": []}


@router.delete("/history")
async def delete_history(
    verdict: Optional[str] = Query(None),
    input_type: Optional[str] = Query(None),
):
    try:
        deleted = clear_history(verdict=verdict, input_type=input_type)
        return {
            "status": "ok",
            "message": "History cleared",
            "deleted": deleted,
            "filters": {"verdict": verdict, "input_type": input_type},
        }
    except Exception as exc:
        logger.warning(f"delete history fallback: {exc}")
        return {
            "status": "error",
            "message": "Could not clear history",
            "deleted": 0,
            "filters": {"verdict": verdict, "input_type": input_type},
        }
