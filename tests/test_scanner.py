import json

import pytest

from app.scanner import (HIGH_AT, SUSPICIOUS_AT, VERDICT_HIGH, VERDICT_SAFE, VERDICT_SUSPICIOUS, ScanConfig,
                         defang, osa_distance, registered_domain, scan_url, skeleton)

OFF = ScanConfig(online=False)
EXAMPLE = "https://www.google.com/url?q=http://paypa1-login.com&source=gmail&ust=1795156542138000&sa=E"


def codes(res):
    return {r["code"] for r in res["reasons"]}


# ------------------------------------------------------------------ the headline example
def test_google_redirect_wrapping_typosquat_is_high_risk():
    r = scan_url(EXAMPLE, OFF)
    assert r["verdict"] == VERDICT_HIGH
    assert r["score"] >= HIGH_AT
    assert r["chain"][0] == EXAMPLE                       # we remember what the user pasted
    assert r["final_url"] == "http://paypa1-login.com"    # ...but judge the REAL destination
    assert {"unwrapped", "typosquat", "http"} <= codes(r)
    assert any("paypal" in x["message"] for x in r["reasons"] if x["code"] == "typosquat")


def test_trusted_host_alone_is_not_enough_to_be_safe():
    # google.com itself is fine, but the *destination inside its redirect* decides the verdict
    assert scan_url("https://www.google.com/search?q=cats", OFF)["verdict"] == VERDICT_SAFE
    assert scan_url("https://www.google.com/url?q=https://en.wikipedia.org/wiki/Cat", OFF)["verdict"] == VERDICT_SAFE


def test_fake_google_domain_is_not_unwrapped():
    r = scan_url("https://google.com.evil.tk/url?q=https://example.org", OFF)
    assert "unwrapped" not in codes(r)
    assert r["verdict"] == VERDICT_HIGH


def test_nested_redirect_wrappers_are_all_unwrapped():
    inner = "http://paypa1-login.com/x"
    google = "https://www.google.com/url?q=" + inner
    fb = "https://l.facebook.com/l.php?u=" + google.replace("&", "%26").replace(":", "%3A").replace("/", "%2F").replace("?", "%3F").replace("=", "%3D")
    r = scan_url(fb, OFF)
    assert r["verdict"] == VERDICT_HIGH
    assert r["final_url"] == inner
    assert len(r["chain"]) == 3


# ------------------------------------------------------------------ things that must stay Safe
@pytest.mark.parametrize("url", [
    "https://www.google.com", "https://mail.google.com/mail/u/0/", "https://accounts.google.co.in/signin",
    "https://github.com/anthropics/anthropic-sdk-python", "https://www.paypal.com/signin",
    "https://www.amazon.in/dp/B0C1234567", "https://sbi.co.in/", "https://onlinesbi.sbi/",
    "https://www.irctc.co.in/nget/train-search", "https://en.wikipedia.org/wiki/Phishing",
    "https://www.hdfcbank.com/personal/pay", "https://paytm.com",
    "github.com/torvalds/linux",                      # no scheme given
    "https://münchen.de",                             # legitimate IDN: noted, not condemned
])
def test_legitimate_sites_stay_safe(url):
    r = scan_url(url, OFF)
    assert r["verdict"] == VERDICT_SAFE, (url, r["reasons"])


# ------------------------------------------------------------------ things that must be flagged
@pytest.mark.parametrize("url,expected_code,expected_verdict", [
    ("http://paypa1-login.com", "typosquat", VERDICT_HIGH),          # leetspeak 1 -> l, plain http, "login"
    ("https://paypall.com/login", "typosquat", VERDICT_HIGH),        # one extra letter + login page
    ("https://gooogle.com", "typosquat", VERDICT_SUSPICIOUS),        # typosquat alone: warn, don't condemn
    ("https://amaz0n-offers.com", "typosquat", VERDICT_SUSPICIOUS),
    ("https://arnazon.com", "typosquat", VERDICT_SUSPICIOUS),        # rn looks like m
    ("https://paypal.com.evil.tk/x", "brand_subdomain", VERDICT_HIGH),
    ("https://paypal.com@evil.top/", "userinfo", VERDICT_HIGH),
    ("https://secure.sbi-kyc-update.top/a.apk", "download", VERDICT_HIGH),
    ("http://2130706433/", "ip_obfuscated", VERDICT_HIGH),
    ("javascript:alert(document.cookie)", "bad_scheme", VERDICT_HIGH),
    ("https://\u0430pple.com/id", "mixed_script", VERDICT_HIGH),    # Cyrillic a + Latin "pple"
    ("https://xn--pple-43d.com", "mixed_script", VERDICT_HIGH),      # same domain in punycode
])
def test_phishing_patterns(url, expected_code, expected_verdict):
    r = scan_url(url, OFF)
    assert expected_code in codes(r), r["reasons"]
    assert r["verdict"] == expected_verdict, (url, r["score"], r["reasons"])


def test_raw_ip_login_is_suspicious():
    r = scan_url("http://203.0.113.5/login", OFF)
    assert r["verdict"] == VERDICT_SUSPICIOUS and "ip_host" in codes(r)


def test_brand_name_on_unrelated_domain_is_flagged():
    r = scan_url("https://hdfc-netbanking-secure.xyz/login", OFF)
    assert "brand_mismatch" in codes(r) and r["verdict"] in (VERDICT_SUSPICIOUS, VERDICT_HIGH)


def test_suspicious_tld_alone_is_a_hint_not_a_verdict():
    r = scan_url("https://my-cool-blog.xyz/", OFF)
    assert "suspicious_tld" in codes(r) and r["verdict"] == VERDICT_SAFE   # 20 < 25


def test_known_false_positive_is_fixed_by_the_allowlist_but_its_near_misses_are_not():
    # PayPay is a real payments brand one letter from "paypal": allow-listed by registered domain.
    assert "typosquat" not in codes(scan_url("https://paypay.com", OFF))
    # An unlisted near-miss is still flagged: the heuristic stays strict, the list is the escape hatch.
    assert "typosquat" in codes(scan_url("https://paypall.com", OFF))


def test_common_word_brand_has_reduced_weight():
    r = scan_url("https://apple-pie-recipes.com", OFF)
    assert r["verdict"] == VERDICT_SAFE   # 'apple' alone is a normal English word


# ------------------------------------------------------------------ helpers
def test_helpers():
    assert skeleton("paypa1") == "paypal" and skeleton("раураl") == "paypal"
    assert osa_distance("paypal", "paypla") == 1 and osa_distance("paypal", "paypall") == 1
    assert registered_domain("a.b.example.co.in") == "example.co.in"
    assert registered_domain("mail.google.com") == "google.com"
    assert defang("http://paypa1-login.com/a") == "hxxp://paypa1-login[.]com/a"
    # wrapped links contain a second "http" — it must be neutralised too
    assert "http" not in defang("https://www.google.com/url?q=http://evil.example").lower()


def test_garbage_input_does_not_crash():
    for s in ["", "   ", "http://", "https://[::1", "http://exa mple.com", "ftp://x.y", "a" * 5000, "http://a:99999999/"]:
        r = scan_url(s, OFF)
        assert r["verdict"] in (VERDICT_SAFE, VERDICT_SUSPICIOUS, VERDICT_HIGH)


# ------------------------------------------------------------------ shorteners (injected network)
def test_short_link_is_expanded_and_judged_by_destination():
    calls = []

    def fake_expand(url, is_public=None):
        calls.append(url)
        return {"chain": [url, "http://paypa1-login.com/verify"], "blocked": False, "error": None}

    cfg = ScanConfig(online=True, expand_fn=fake_expand, tls_fn=lambda h, p=443: {"ok": True},
                     is_public=lambda h: True)
    r = scan_url("https://bit.ly/3xYz", cfg)
    assert calls == ["https://bit.ly/3xYz"]
    assert r["verdict"] == VERDICT_HIGH and r["final_url"] == "http://paypa1-login.com/verify"
    assert "shortener" in codes(r)


def test_short_link_offline_is_noted_not_expanded():
    r = scan_url("https://bit.ly/3xYz", OFF)
    assert "shortener" in codes(r)
    assert any("not expanded" in n for n in r["notes"])


def test_only_known_shorteners_are_ever_fetched():
    def boom(*a, **k):
        raise AssertionError("must not fetch arbitrary user URLs (it would tip off the attacker)")

    cfg = ScanConfig(online=True, expand_fn=boom, tls_fn=lambda h, p=443: {"ok": True}, is_public=lambda h: True)
    scan_url("https://example.org/page", cfg)


# ------------------------------------------------------------------ TLS + private targets (injected)
def test_invalid_certificate_adds_points():
    cfg = ScanConfig(online=True, tls_fn=lambda h, p=443: {"ok": False, "error": "self-signed certificate"},
                     is_public=lambda h: True)
    r = scan_url("https://some-random-site.com", cfg)
    assert "bad_cert" in codes(r) and r["verdict"] == VERDICT_SUSPICIOUS


def test_unreachable_host_is_not_punished():
    cfg = ScanConfig(online=True, tls_fn=lambda h, p=443: {"ok": None, "error": "timeout"}, is_public=lambda h: True)
    r = scan_url("https://some-random-site.com", cfg)
    assert r["verdict"] == VERDICT_SAFE and any("TLS handshake" in n for n in r["notes"])


def test_private_targets_are_never_contacted():
    def boom(*a, **k):
        raise AssertionError("SSRF: tried to contact a private address")

    cfg = ScanConfig(online=True, expand_fn=boom, tls_fn=boom, vt_key="k", gsb_key="k", http_json=boom,
                     is_public=lambda h: False)
    r = scan_url("https://192.168.1.1/admin", cfg)
    assert "private_target" in codes(r)


# ------------------------------------------------------------------ threat intel (mocked HTTP)
def _intel_cfg(http, **kw):
    return ScanConfig(online=True, tls_fn=lambda h, p=443: {"ok": True}, is_public=lambda h: True, http_json=http, **kw)


def test_virustotal_malicious_consensus_is_high_risk_and_key_never_leaks():
    secret = "VT-SECRET-KEY-123"

    def http(method, url, headers=None, body=None):
        assert "virustotal.com/api/v3/urls/" in url and headers["x-apikey"] == secret
        return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 1, "harmless": 50}}}}

    r = scan_url("https://perfectly-normal-looking.com", _intel_cfg(http, vt_key=secret))
    assert r["verdict"] == VERDICT_HIGH and r["mode"] == "online+intel" and "vt_malicious" in codes(r)
    assert secret not in json.dumps(r)


def test_safe_browsing_match_is_high_risk():
    key = "GSB-KEY-XYZ"

    def http(method, url, headers=None, body=None):
        assert method == "POST" and "threatMatches:find" in url
        assert body["threatInfo"]["threatEntries"][0]["url"].startswith("https://")
        return 200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}

    r = scan_url("https://perfectly-normal-looking.com", _intel_cfg(http, gsb_key=key))
    assert r["verdict"] == VERDICT_HIGH and "gsb_match" in codes(r)
    assert key not in json.dumps(r)


def test_intel_errors_fall_back_to_heuristics():
    r = scan_url("https://perfectly-normal-looking.com", _intel_cfg(lambda *a, **k: (None, {"error": "URLError"}), vt_key="k", gsb_key="k"))
    assert r["verdict"] == VERDICT_SAFE
    assert r["intel"]["virustotal"]["status"] == "error"


def test_no_api_keys_means_heuristics_only_and_says_so():
    r = scan_url("https://perfectly-normal-looking.com", _intel_cfg(lambda *a, **k: pytest.fail("no keys => no API calls"), check_age=False))
    assert r["mode"] == "online" and any("No VirusTotal" in n for n in r["notes"])


def test_threshold_constants():
    assert SUSPICIOUS_AT < HIGH_AT
