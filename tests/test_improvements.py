"""Gap-closing features: look-alike allow-list, wider brand/wording coverage, domain age, Telegram push."""
import datetime as dt

import pytest

from app import rdap
from app.scanner import VERDICT_HIGH, VERDICT_SAFE, VERDICT_SUSPICIOUS, ScanConfig, scan_url
from app.textscan import analyze_text, scan_message

OFF = ScanConfig(online=False)


def codes(res):
    return {r["code"] for r in res["reasons"]}


# ------------------------------------------------------------------ allow-list of real look-alikes
@pytest.mark.parametrize("url", ["https://paypay.com", "https://www.paypay.com/login", "https://paypay.ne.jp"])
def test_known_real_lookalikes_are_not_flagged(url):
    r = scan_url(url, OFF)
    assert "typosquat" not in codes(r) and "brand_mismatch" not in codes(r)
    assert "allowlisted" in codes(r)


def test_allowlist_matches_the_registered_domain_only():
    # a trusted name used as a subdomain of someone else's domain must NOT inherit trust
    r = scan_url("https://paypay.com.evil.tk/login", OFF)
    assert "allowlisted" not in codes(r) and r["verdict"] != VERDICT_SAFE
    # and a near-miss of the allow-listed name is still a typosquat of the brand
    assert "typosquat" in codes(scan_url("https://paypa1.com", OFF))


def test_user_can_extend_the_allowlist_via_config():
    assert "typosquat" in codes(scan_url("https://paypall.com", OFF))
    cfg = ScanConfig(online=False, safe_domains=frozenset({"paypall.com"}))
    assert "typosquat" not in codes(scan_url("https://paypall.com", cfg))


def test_safe_domains_env_is_parsed(monkeypatch):
    monkeypatch.setenv("SAFE_DOMAINS", " Paypall.com , ,example.org ")
    assert ScanConfig.from_env().safe_domains == frozenset({"paypall.com", "example.org"})


# ------------------------------------------------------------------ more brands
@pytest.mark.parametrize("url", [
    "https://coinbase-wallet-verify.com", "https://binance-login-secure.top", "https://parivahan-challan.top/pay",
    "https://digilocker-kyc.xyz", "https://swiggy-refund.top", "https://docusign-review.click",
    "https://spotify-billing-update.com", "https://usps-redelivery.top", "https://wellsfargo-secure-login.com",
])
def test_added_brands_are_caught_on_unrelated_domains(url):
    assert scan_url(url, OFF)["verdict"] != VERDICT_SAFE


@pytest.mark.parametrize("url", [
    "https://www.coinbase.com", "https://binance.com", "https://parivahan.gov.in", "https://echallan.parivahan.gov.in",
    "https://digilocker.gov.in", "https://www.zomato.com", "https://purchase-order-tracker.com",
    "https://steamboat-hotels.com",
])
def test_added_brands_do_not_flag_the_real_sites_or_ordinary_words(url):
    assert scan_url(url, OFF)["verdict"] == VERDICT_SAFE


# ------------------------------------------------------------------ wording coverage
@pytest.mark.parametrize("text,code", [
    ("Aapka SBI account band ho jayega, turant KYC update karo", "hinglish_threat"),
    ("Aapka bijli connection kat jayega aaj raat, abhi bill update karein", "hinglish_threat"),
    ("Your traffic challan of Rs 500 is pending, pay now to avoid court notice", "challan"),
    ("Work from home! Earn Rs 5000 per day by liking videos, join WhatsApp group", "job_scam"),
    ("Install AnyDesk so our executive can fix your account", "remote_access"),
    ("Guaranteed 30% returns daily on crypto, limited slots, invest now", "investment_scam"),
])
def test_new_scam_wording_rules(text, code):
    r = analyze_text(text)
    assert code in {x["code"] for x in r["reasons"]} and r["score"] >= 20


@pytest.mark.parametrize("text", [
    "Meeting moved to 3pm, see you in the conference room.",
    "Your traffic report for today: light congestion near the ring road.",
    "I use TeamViewer at work, but our IT department installed it, nothing to do with this chat.",
])
def test_new_wording_rules_do_not_trip_on_normal_chat(text):
    assert analyze_text(text)["score"] < 25


def test_hinglish_scam_message_is_at_least_suspicious():
    assert scan_message("Aapka SBI account band ho jayega, turant KYC update karo", OFF)["verdict"] != VERDICT_SAFE


# ------------------------------------------------------------------ RDAP / domain age
NOW = dt.datetime.now(dt.timezone.utc)  # must match the scanner clock, or ages drift as days pass


def _rdap_body(days_ago, action="registration"):
    d = (NOW - dt.timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"events": [{"eventAction": "last changed", "eventDate": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")},
                       {"eventAction": action, "eventDate": d}]}


def test_rdap_parses_registration_date():
    seen = {}

    def http(method, url, headers=None, body=None):
        seen["url"] = url
        return 200, _rdap_body(3)

    assert rdap.registration_age_days("fresh-example.com", http, now=NOW) == 3
    assert seen["url"] == "https://rdap.org/domain/fresh-example.com"


@pytest.mark.parametrize("resp", [(404, {}), (None, {"error": "URLError"}), (200, {}), (200, {"events": "x"}),
                                  (200, {"events": [{"eventAction": "registration", "eventDate": "garbage"}]}),
                                  (200, _rdap_body(5, action="expiration"))])
def test_rdap_failures_mean_unknown_never_an_exception(resp):
    assert rdap.registration_age_days("example.com", lambda *a, **k: resp, now=NOW) is None


@pytest.mark.parametrize("bad", ["", "a b.com", "evil.com/../x", "x.com?q=1", "-bad.com", "localhost", "1.2.3.4",
                                 "a" * 300 + ".com"])
def test_rdap_refuses_to_build_a_url_from_a_weird_domain(bad):
    called = []
    assert rdap.registration_age_days(bad, lambda *a, **k: called.append(1) or (200, {}), now=NOW) is None
    assert not called


def test_idn_domains_are_looked_up_in_punycode():
    seen = {}
    def http(method, url, headers=None, body=None):
        seen["u"] = url
        return 200, {}

    rdap.registration_age_days("münchen-test.de", http, now=NOW)
    assert seen["u"] == "https://rdap.org/domain/xn--mnchen-test-thb.de"


def _age_cfg(days, **kw):
    def http(method, url, headers=None, body=None):
        return 200, _rdap_body(days)
    return ScanConfig(online=True, tls_fn=lambda h, p=443: {"ok": True}, is_public=lambda h: True,
                      http_json=http, **kw)


@pytest.mark.parametrize("days,points,verdict", [(2, 40, VERDICT_SAFE), (20, 30, VERDICT_SAFE), (60, 15, VERDICT_SAFE),
                                                 (400, 0, VERDICT_SAFE)])
def test_domain_age_adds_graduated_points(days, points, verdict):
    r = scan_url("https://some-new-shop.example", _age_cfg(days))
    got = [x["points"] for x in r["reasons"] if x["code"] == "new_domain"]
    assert (got[0] if got else 0) == points
    assert r["verdict"] == (VERDICT_SUSPICIOUS if points >= 25 else verdict)


def test_a_new_domain_plus_a_second_weak_signal_is_high_risk():
    r = scan_url("http://account-verify-help.example/login", _age_cfg(3))
    assert r["verdict"] == VERDICT_HIGH and "new_domain" in codes(r)


def test_age_lookup_is_skipped_for_ips_allowlisted_and_known_brands_and_when_disabled():
    calls = []

    def http(method, url, headers=None, body=None):
        calls.append(url)
        return 200, _rdap_body(1)

    base = dict(online=True, tls_fn=lambda h, p=443: {"ok": True}, is_public=lambda h: True, http_json=http)
    scan_url("http://8.8.8.8/", ScanConfig(**base))
    scan_url("https://paypay.com", ScanConfig(**base))
    scan_url("https://www.google.com", ScanConfig(**base))
    scan_url("https://fresh.example", ScanConfig(**base, check_age=False))
    assert not [c for c in calls if "rdap" in c]


def test_age_lookup_failure_adds_a_note_not_a_penalty():
    cfg = ScanConfig(online=True, tls_fn=lambda h, p=443: {"ok": True}, is_public=lambda h: True,
                     http_json=lambda *a, **k: (None, {"error": "URLError"}))
    r = scan_url("https://some-new-shop.example", cfg)
    assert "new_domain" not in codes(r) and any("age" in n.lower() for n in r["notes"])


def test_offline_mode_never_does_an_age_lookup():
    def boom(*a, **k):
        raise AssertionError("network used in offline mode")
    assert scan_url("https://fresh.example", ScanConfig(online=False, http_json=boom))["verdict"] == VERDICT_SAFE


# ------------------------------------------------------------------ Telegram push for serious alerts
from app.service import Service, Settings


class FakeApi:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def __call__(self, token, method, payload, timeout=40):
        if self.fail:
            raise RuntimeError("telegram down: token=TOKEN")
        self.calls.append((method, payload))
        return {"ok": True}


def _svc(tmp_path, api, **kw):
    base = dict(api_token="t", agent_token="agent", tg_token="TOKEN", tg_allowed=frozenset({111, 222}),
                db_path=str(tmp_path / "a.db"))
    base.update(kw)
    return Service(Settings(**base), OFF, tg_api=api)


@pytest.mark.parametrize("sev", ["high", "critical"])
def test_serious_alerts_are_pushed_to_every_allowed_chat_as_plain_text(tmp_path, sev):
    api = FakeApi()
    s = _svc(tmp_path, api)
    status, _ = s.alert_post({"source": "vps", "severity": sev, "title": "SSH brute force", "detail": "52 failed logins"}, "agent")
    assert status == 201
    assert sorted(p["chat_id"] for _, p in api.calls) == [111, 222]
    for method, p in api.calls:
        assert method == "sendMessage" and "parse_mode" not in p
        assert "SSH brute force" in p["text"] and "vps" in p["text"] and sev.upper() in p["text"]
        assert p["link_preview_options"] == {"is_disabled": True}


@pytest.mark.parametrize("sev", ["info", "low", "medium"])
def test_minor_alerts_are_not_pushed(tmp_path, sev):
    api = FakeApi()
    _svc(tmp_path, api).alert_post({"source": "vps", "severity": sev, "title": "x"}, "agent")
    assert api.calls == []


def test_push_can_be_switched_off_and_needs_a_bot(tmp_path):
    api = FakeApi()
    _svc(tmp_path, api, push_alerts=False).alert_post({"source": "v", "severity": "critical", "title": "x"}, "agent")
    assert api.calls == []
    no_bot = Service(Settings(api_token="t", agent_token="agent", db_path=str(tmp_path / "b.db")), OFF)
    assert no_bot.alert_post({"source": "v", "severity": "critical", "title": "x"}, "agent")[0] == 201


def test_a_telegram_outage_never_breaks_alert_storage_or_leaks_the_token(tmp_path, caplog):
    s = _svc(tmp_path, FakeApi(fail=True))
    status, body = s.alert_post({"source": "v", "severity": "critical", "title": "x"}, "agent")
    assert status == 201
    assert s.alerts_list("t")[1]["alerts"][0]["title"] == "x"      # the alert is still stored
    assert "TOKEN" not in caplog.text


def test_rejected_alerts_are_not_pushed(tmp_path):
    api = FakeApi()
    s = _svc(tmp_path, api)
    assert s.alert_post({"source": "v", "severity": "critical", "title": "x"}, "WRONG")[0] == 401
    assert s.alert_post({"source": "v", "severity": "nonsense", "title": "x"}, "agent")[0] == 422
    assert api.calls == []


def test_long_hostile_text_is_truncated_in_the_push(tmp_path):
    api = FakeApi()
    _svc(tmp_path, api).alert_post({"source": "v", "severity": "high", "title": "T" * 500, "detail": "D" * 5000}, "agent")
    assert all(len(p["text"]) <= 600 for _, p in api.calls)
