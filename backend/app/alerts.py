"""Tiny SQLite alert store for the unified feed (VPS agent + laptop agent -> phone)."""
from __future__ import annotations

import os
import sqlite3
import time
from typing import Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_ROWS = 500


def _conn(db_path: str) -> sqlite3.Connection:
    d = os.path.dirname(db_path)
    if d:
        os.makedirs(d, exist_ok=True)
    c = sqlite3.connect(db_path)
    c.execute("CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,"
              " source TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL)")
    return c


def add_alert(db_path: str, source: str, severity: str, title: str, detail: str = "",
              now: Optional[float] = None) -> int:
    severity = (severity or "info").lower()
    if severity not in SEVERITIES:
        raise ValueError("severity must be one of " + ", ".join(SEVERITIES))
    source, title, detail = source.strip()[:40], title.strip()[:120], (detail or "").strip()[:500]
    if not source or not title:
        raise ValueError("source and title are required")
    with _conn(db_path) as c:  # parametrised SQL only
        cur = c.execute("INSERT INTO alerts (ts, source, severity, title, detail) VALUES (?,?,?,?,?)",
                        (now or time.time(), source, severity, title, detail))
        c.execute("DELETE FROM alerts WHERE id <= (SELECT MAX(id) FROM alerts) - ?", (MAX_ROWS,))
        return cur.lastrowid


def list_alerts(db_path: str, limit: int = 50) -> list[dict]:
    limit = max(1, min(int(limit), 200))
    with _conn(db_path) as c:
        rows = c.execute("SELECT id, ts, source, severity, title, detail FROM alerts ORDER BY id DESC LIMIT ?",
                         (limit,)).fetchall()
    return [dict(id=r[0], ts=r[1], source=r[2], severity=r[3], title=r[4], detail=r[5]) for r in rows]


def severity_counts(db_path: str, since_ts: float) -> dict:
    """Alerts per severity since a timestamp (for the dashboard)."""
    with _conn(db_path) as c:
        rows = c.execute("SELECT severity, COUNT(*) FROM alerts WHERE ts >= ? GROUP BY severity", (since_ts,)).fetchall()
    out = {k: 0 for k in SEVERITIES}
    out.update({sev: n for sev, n in rows})
    out["total"] = sum(out[k] for k in SEVERITIES)
    return out
