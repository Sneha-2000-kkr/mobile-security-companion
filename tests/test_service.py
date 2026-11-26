import pytest

from app import alerts
from app.scanner import ScanConfig
from app.service import RateLimiter, SECURITY_HEADERS, Service, Settings

OFF = ScanConfig(online=False)
EXAMPLE = "https://www.google.com/url?q=http://paypa1-login.com&source=gmail&ust=1795156542138000&sa=E"


def make(tmp_path, **kw):
    base = dict(api_token="tok", agent_token="agent", db_path=str(tmp_path / "a.db"))
    base.update(kw)
    return Service(Settings(**base), OFF)


# ------------------------------------------------------------------ auth
def test_scan_requires_the_api_token(tmp_path):
    s = make(tmp_path)
    assert s.scan("http://x.example", None, "1.1.1.1")[0] == 401
    assert s.scan("http://x.example", "wrong", "1.1.1.1")[0] == 401
    assert s.scan("http://x.example", "tok", "1.1.1.1")[0] == 200


def test_server_without_token_refuses_unless_dev_mode(tmp_path):
    assert make(tmp_path, api_token="").scan("http://x.example", None, "1.1.1.1")[0] == 503
    assert make(tmp_path, api_token="", dev_mode=True).scan("http://x.example", None, "1.1.1.1")[0] == 200


def test_empty_token_header_never_matches_an_empty_configured_token(tmp_path):
    s = make(tmp_path, api_token="")
    assert s.alerts_list("", 10)[0] == 503


def test_scan_returns_the_verdict_for_the_example_url(tmp_path):
    status, body = make(tmp_path).scan(EXAMPLE, "tok", "9.9.9.9")
    assert status == 200 and body["verdict"] == "High-Risk Phishing"


def test_scan_input_validation(tmp_path):
    s = make(tmp_path)
    assert s.scan("", "tok", "ip")[0] == 422
    assert s.scan("   ", "tok", "ip")[0] == 422
    assert s.scan("a" * 4001, "tok", "ip")[0] == 422


def test_rate_limit_is_per_ip(tmp_path):
    s = make(tmp_path, rate_per_min=2)
    assert [s.scan("http://x.example", "tok", "1.1.1.1")[0] for _ in range(3)] == [200, 200, 429]
    assert s.scan("http://x.example", "tok", "2.2.2.2")[0] == 200


def test_rate_limiter_window_expires():
    now = [0.0]
    rl = RateLimiter(1, 60, clock=lambda: now[0])
    assert rl.allow("k") and not rl.allow("k")
    now[0] = 61
    assert rl.allow("k")


def test_client_ip_only_trusts_forwarded_header_behind_your_proxy(tmp_path):
    assert make(tmp_path).client_ip("10.0.0.1", "6.6.6.6") == "10.0.0.1"
    assert make(tmp_path, trust_proxy=True).client_ip("10.0.0.1", "6.6.6.6, 7.7.7.7") == "7.7.7.7"


def test_whoami(tmp_path):
    s = make(tmp_path)
    assert s.whoami("tok", "203.0.113.9") == (200, {"ip": "203.0.113.9"})
    assert s.whoami("nope", "203.0.113.9")[0] == 401


# ------------------------------------------------------------------ alerts
def test_alert_roundtrip_newest_first(tmp_path):
    s = make(tmp_path)
    assert s.alert_post({"source": "vps", "severity": "high", "title": "SSH brute force", "detail": "52 failures"}, "agent")[0] == 201
    assert s.alert_post({"source": "laptop", "severity": "info", "title": "Backup done"}, "agent")[0] == 201
    status, body = s.alerts_list("tok", 10)
    assert status == 200 and [a["title"] for a in body["alerts"]] == ["Backup done", "SSH brute force"]


def test_alert_posting_needs_the_agent_token_not_the_api_token(tmp_path):
    s = make(tmp_path)
    ok = {"source": "vps", "title": "t"}
    assert s.alert_post(ok, None)[0] == 401
    assert s.alert_post(ok, "tok")[0] == 401                  # phone token must not be able to forge agent alerts
    assert make(tmp_path, agent_token="").alert_post(ok, "")[0] == 503


@pytest.mark.parametrize("body", [{"source": "", "title": "t"}, {"source": "s", "title": ""},
                                  {"source": "s", "title": "t", "severity": "apocalyptic"}])
def test_alert_validation(tmp_path, body):
    assert make(tmp_path).alert_post(body, "agent")[0] == 422


def test_alert_fields_are_truncated_and_sql_injection_is_inert(tmp_path):
    s = make(tmp_path)
    evil = "x'); DROP TABLE alerts;--"
    s.alert_post({"source": "s" * 100, "title": evil + "t" * 500, "detail": "d" * 900}, "agent")
    a = s.alerts_list("tok", 5)[1]["alerts"][0]
    assert len(a["source"]) == 40 and len(a["title"]) == 120 and len(a["detail"]) == 500
    assert a["title"].startswith(evil)
    assert len(s.alerts_list("tok", 5)[1]["alerts"]) == 1      # table still exists


def test_alert_store_is_pruned(tmp_path, monkeypatch):
    monkeypatch.setattr(alerts, "MAX_ROWS", 3)
    s = make(tmp_path)
    for i in range(6):
        s.alert_post({"source": "s", "title": f"t{i}"}, "agent")
    titles = [a["title"] for a in s.alerts_list("tok", 50)[1]["alerts"]]
    assert titles == ["t5", "t4", "t3"]                         # only the newest MAX_ROWS kept


def test_security_headers_block_inline_script_and_framing():
    csp = SECURITY_HEADERS["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp and "frame-ancestors 'none'" in csp
    assert "api.pwnedpasswords.com" in csp           # the ONLY third party that ever sees (a hash prefix of) anything
