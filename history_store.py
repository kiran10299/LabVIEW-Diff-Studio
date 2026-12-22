"""Local SQLite Diff & Audit History + Quality Trend Store for LabVIEW Diff Studio v7."""

from __future__ import annotations

import json
import os
import sqlite3
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional

_DEFAULT_DB = Path(__file__).parent / "data" / "history.sqlite"


def _db_path() -> Path:
    env_p = os.environ.get("LVDIFF_HISTORY_DB", "").strip()
    p = Path(env_p) if env_p else _DEFAULT_DB
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _conn() -> sqlite3.Connection:
    con = sqlite3.connect(str(_db_path()), timeout=10)
    con.row_factory = sqlite3.Row
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            kind TEXT NOT NULL,
            name_a TEXT,
            name_b TEXT,
            path_a TEXT,
            path_b TEXT,
            risk TEXT,
            health_a INTEGER,
            health_b INTEGER,
            spaghetti_a INTEGER,
            spaghetti_b INTEGER,
            subvis_a INTEGER,
            subvis_b INTEGER,
            critical INTEGER,
            report BLOB
        )
        """
    )
    con.commit()
    return con


def save_report(kind: str, report: Dict[str, Any]) -> int:
    """Persist a diff or single-VI audit snapshot (zlib-compressed JSON)."""
    ts = report.get("generated_at") or time.strftime("%Y-%m-%d %H:%M:%S")
    if kind == "single":
        v = report.get("vi") or {}
        va = report.get("vi_analyzer") or {}
        sp = report.get("spaghetti") or {}
        name_a = v.get("filename") or ""
        name_b = ""
        path_a = report.get("path") or ""
        path_b = ""
        health_a = int(va.get("score") or 0)
        health_b = None
        spag_a = int(sp.get("score") or 0)
        spag_b = None
        sub_a = int(v.get("subvi_count") or 0)
        sub_b = None
        risk = "high" if health_a < 50 else ("medium" if health_a < 75 else "low")
        crit = int((va.get("counts") or {}).get("fail") or 0)
    else:
        c = report.get("counts") or {}
        va_a = report.get("vi_a") or {}
        va_b = report.get("vi_b") or {}
        name_a = va_a.get("filename") or ""
        name_b = va_b.get("filename") or ""
        path_a = report.get("path_a") or ""
        path_b = report.get("path_b") or ""
        health_a = c.get("health_a")
        health_b = c.get("health_b")
        spag_a = int((va_a.get("spaghetti") or {}).get("score") or 0)
        spag_b = int((va_b.get("spaghetti") or {}).get("score") or 0)
        sub_a = c.get("subvis_a")
        sub_b = c.get("subvis_b")
        risk = report.get("risk") or "info"
        crit = int(c.get("critical") or 0)

    blob = zlib.compress(json.dumps(report).encode("utf-8"), level=6)
    with _conn() as con:
        cur = con.execute(
            """
            INSERT INTO history (
                created_at, kind, name_a, name_b, path_a, path_b, risk,
                health_a, health_b, spaghetti_a, spaghetti_b, subvis_a, subvis_b,
                critical, report
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts, kind, name_a, name_b, path_a, path_b, risk,
                health_a, health_b, spag_a, spag_b, sub_a, sub_b, crit, blob,
            ),
        )
        con.commit()
        return int(cur.lastrowid)


def list_history(limit: int = 100, q: str = "") -> List[Dict[str, Any]]:
    lim = max(1, min(500, int(limit or 100)))
    qq = (q or "").strip()
    with _conn() as con:
        if qq:
            like = f"%{qq}%"
            rows = con.execute(
                """
                SELECT id, created_at, kind, name_a, name_b, path_a, path_b, risk,
                       health_a, health_b, spaghetti_a, spaghetti_b, subvis_a, subvis_b, critical
                FROM history
                WHERE name_a LIKE ? OR name_b LIKE ? OR path_a LIKE ? OR path_b LIKE ? OR kind LIKE ?
                ORDER BY id DESC LIMIT ?
                """,
                (like, like, like, like, like, lim),
            ).fetchall()
        else:
            rows = con.execute(
                """
                SELECT id, created_at, kind, name_a, name_b, path_a, path_b, risk,
                       health_a, health_b, spaghetti_a, spaghetti_b, subvis_a, subvis_b, critical
                FROM history ORDER BY id DESC LIMIT ?
                """,
                (lim,),
            ).fetchall()
    return [dict(r) for r in rows]


def get_report(row_id: int) -> Optional[Dict[str, Any]]:
    with _conn() as con:
        row = con.execute("SELECT id, kind, report FROM history WHERE id = ?", (int(row_id),)).fetchone()
    if not row or not row["report"]:
        return None
    data = json.loads(zlib.decompress(row["report"]).decode("utf-8"))
    return {"id": int(row["id"]), "kind": row["kind"], "report": data}


def trend(name: str) -> List[Dict[str, Any]]:
    target = (name or "").strip()
    if not target:
        return []
    with _conn() as con:
        rows = con.execute(
            """
            SELECT created_at, kind, name_a, name_b,
                   health_a, health_b, spaghetti_a, spaghetti_b, subvis_a, subvis_b
            FROM history
            WHERE name_a = ? OR name_b = ?
            ORDER BY id ASC
            """,
            (target, target),
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        if r["kind"] == "single" or r["name_a"] == target and r["name_b"] != target:
            out.append({
                "created_at": r["created_at"],
                "health": r["health_a"],
                "spaghetti": r["spaghetti_a"],
                "subvis": r["subvis_a"],
            })
        else:
            out.append({
                "created_at": r["created_at"],
                "health": r["health_b"] if r["health_b"] is not None else r["health_a"],
                "spaghetti": r["spaghetti_b"] if r["spaghetti_b"] is not None else r["spaghetti_a"],
                "subvis": r["subvis_b"] if r["subvis_b"] is not None else r["subvis_a"],
            })
    return out
