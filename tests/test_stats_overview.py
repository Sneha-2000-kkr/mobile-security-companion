import sqlite3
import time

from app import stats
from app.scanner import ScanConfig
from app.service import Service, Settings
from app.telegram_bot import Bot

OFF = ScanConfig(online=False)
DAY = 86400


def test_counters_group_by_utc_day_and_fill_gaps(tmp_path):
    db = str(tmp_path / "s.db")
    now = 1_800_000_000.0
    stats.record_scan(db, "High-Risk Phishing", now)
    stats.record_scan(db, "High-Risk Phishing", now)
    stats.record_scan(db, "Safe", now - 2 * DAY)
    stats.record_scan(db, "Suspicious", now - 10 * DAY)      # outside the 7-day window
    stats.record_scan(db, "nonsense", now)                    # ignored
    s = stats.summary(db, 7, now)
    assert len(s["days"]) == 7 and s["days"][-1]["high"] == 2 and s["days"][-3]["safe"] == 1
    assert s["totals"] == {"safe": 1, "suspicious": 0, "high": 2, "total": 3}


def test_counters_store_no_content_only_numbers(tmp_path):
    db = str(tmp_path / "s.db")
    stats.record_scan(db, "High-Risk Phishing")
    with sqlite3.connect(db) as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(daily_scans)")]
        raw = repr(c.execute("SELECT * FROM daily_scans").fetchall())
    assert cols == ["day", "verdict", "n"] and "http" not in raw


def test_old_rows_are_pruned(tmp_path):
    db = str(tmp_path / "s.db")
    now = 1_800_000_000.0
    stats.record_scan(db, "Safe", now - 100 * DAY)
    stats.record_scan(db, "Safe", now)
    with sqlite3.connect(db) as c:
        assert c.execute("SELECT COUNT(*) FROM daily_scans").fetchone()[0] == 1


def mk(tmp_path, **kw):
    base = dict(api_token="tok", agent_token="agent", db_path=str(tmp_path / "a.db"))
    base.update(kw)
    return Service(Settings(**base), OFF)


def test_scan_feeds_the_overview(tmp_path):
    s = mk(tmp_path)
    s.scan("http://paypa1-login.com", "tok", "ip")
    s.scan("https://en.wikipedia.org/wiki/Phishing", "tok", "ip")
    s.alert_post({"source": "vps", "severity": "high", "title": "t"}, "agent")
    st, body = s.overview("tok")
    assert st == 200
    assert body["scans"]["totals"]["high"] == 1 and body["scans"]["totals"]["safe"] == 1
    assert body["alerts"]["high"] == 1 and body["alerts"]["total"] == 1
    assert body["recent_alerts"][0]["title"] == "t"
    assert body["integrations"] == {"heuristics": True, "tls_probe": False, "virustotal": False,
                                    "safe_browsing": False, "telegram": False, "telegram_chats": 0}


def test_overview_needs_token_and_never_leaks_keys(tmp_path):
    assert mk(tmp_path).overview(None)[0] == 401
    s = Service(Settings(api_token="tok", db_path=str(tmp_path / "b.db")), ScanConfig(online=True, vt_key="SECRETVT", gsb_key="SECRETGSB"))
    body = s.overview("tok")[1]
    assert body["integrations"]["virustotal"] is True and "SECRET" not in repr(body)


def test_bot_scans_count_towards_the_dashboard(tmp_path):
    api = lambda *a, **k: {"ok": True}
    s = Service(Settings(api_token="t", tg_token="T", tg_allowed=frozenset({1}), tg_secret="x",
                         db_path=str(tmp_path / "a.db")), OFF, tg_api=api)
    s.telegram_update({"message": {"chat": {"id": 1}, "text": "http://paypa1-login.com"}}, "x")
    assert s.overview("t")[1]["scans"]["totals"]["high"] == 1
    assert s.overview("t")[1]["integrations"]["telegram"] is True


def test_a_failing_stats_hook_never_breaks_the_bot():
    def boom(v):
        raise RuntimeError("db locked")
    bot = Bot("T", {1}, OFF, None, api=lambda *a, **k: {"ok": True}, on_scan=boom)
    assert "HIGH-RISK" in bot.handle_update({"message": {"chat": {"id": 1}, "text": "http://paypa1-login.com"}})
