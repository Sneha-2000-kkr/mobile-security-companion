"""Privacy-preserving usage counters for the dashboard.

Stores ONLY a per-day count per verdict ("safe" / "suspicious" / "high"). No URLs, no message text,
no chat IDs, no IP addresses. Days are UTC dates. Rows older than 90 days are deleted.
"""
from __future__ import annotations

import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

KEYS = {"Safe": "safe", "Suspicious": "suspicious", "High-Risk Phishing": "high"}
RETENTION_DAYS = 90


def _conn(db_path: str) -> sqlite3.Connection:
    d = os.path.dirname(db_path)
    if d:
        os.makedirs(d, exist_ok=True)
    c = sqlite3.connect(db_path)
    c.execute("CREATE TABLE IF NOT EXISTS daily_scans (day TEXT NOT NULL, verdict TEXT NOT NULL,"
              " n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, verdict))")
    return c


def _day(now: Optional[float]) -> str:
    return datetime.fromtimestamp(now if now is not None else time.time(), timezone.utc).strftime("%Y-%m-%d")


def record_scan(db_path: str, verdict: str, now: Optional[float] = None) -> None:
    key = KEYS.get(verdict)
    if not key:
        return
    cutoff = (datetime.fromtimestamp(now if now is not None else time.time(), timezone.utc)
              - timedelta(days=RETENTION_DAYS)).strftime("%Y-%m-%d")
    with _conn(db_path) as c:
        c.execute("INSERT INTO daily_scans (day, verdict, n) VALUES (?, ?, 1) "
                  "ON CONFLICT(day, verdict) DO UPDATE SET n = n + 1", (_day(now), key))
        c.execute("DELETE FROM daily_scans WHERE day < ?", (cutoff,))


def summary(db_path: str, days: int = 7, now: Optional[float] = None) -> dict:
    days = max(1, min(int(days), 90))
    end = datetime.fromtimestamp(now if now is not None else time.time(), timezone.utc).date()
    labels = [(end - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(days - 1, -1, -1)]
    buckets = {d: {"day": d, "safe": 0, "suspicious": 0, "high": 0} for d in labels}
    with _conn(db_path) as c:
        rows = c.execute("SELECT day, verdict, n FROM daily_scans WHERE day >= ?", (labels[0],)).fetchall()
    for day, verdict, n in rows:
        if day in buckets and verdict in ("safe", "suspicious", "high"):
            buckets[day][verdict] = n
    series = [buckets[d] for d in labels]
    totals = {k: sum(b[k] for b in series) for k in ("safe", "suspicious", "high")}
    totals["total"] = totals["safe"] + totals["suspicious"] + totals["high"]
    return {"days": series, "totals": totals}
