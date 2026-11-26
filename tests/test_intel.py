import base64

from app import intel


def test_virustotal_url_id_is_unpadded_urlsafe_base64_and_key_goes_in_header():
    seen = {}

    def http(method, url, headers=None, body=None):
        seen.update(method=method, url=url, headers=headers)
        return 404, {}

    url = "http://paypa1-login.com/?a=b&c=d"
    res = intel.vt_lookup(url, "KEY", http)
    uid = seen["url"].rsplit("/", 1)[1]
    assert "=" not in uid
    assert base64.urlsafe_b64decode(uid + "=" * (-len(uid) % 4)).decode() == url
    assert seen["method"] == "GET" and seen["headers"] == {"x-apikey": "KEY"}
    assert res == {"source": "virustotal", "status": "unknown"}          # 404 = never analysed, not an error


def test_virustotal_parses_stats():
    http = lambda *a, **k: (200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 70}}}})
    assert intel.vt_lookup("http://x.y", "K", http) == {
        "source": "virustotal", "status": "ok", "malicious": 2, "suspicious": 1, "harmless": 70}


def test_virustotal_errors_are_reported_without_secrets():
    r = intel.vt_lookup("http://x.y", "SECRET", lambda *a, **k: (429, {}))
    assert r["status"] == "error" and "SECRET" not in str(r) and "429" in r["detail"]
    r = intel.vt_lookup("http://x.y", "SECRET", lambda *a, **k: (None, {"error": "URLError"}))
    assert r["detail"] == "unreachable"


def test_safe_browsing_clean_and_match():
    clean = intel.gsb_lookup("http://x.y", "K", lambda *a, **k: (200, {}))
    assert clean == {"source": "safe_browsing", "status": "ok", "matched": False, "threats": []}
    hit = intel.gsb_lookup("http://x.y", "K", lambda *a, **k: (200, {"matches": [
        {"threatType": "MALWARE"}, {"threatType": "SOCIAL_ENGINEERING"}, {"threatType": "MALWARE"}]}))
    assert hit["matched"] and hit["threats"] == ["MALWARE", "SOCIAL_ENGINEERING"]


def test_safe_browsing_http_error():
    r = intel.gsb_lookup("http://x.y", "SECRET", lambda *a, **k: (403, {"error": {"message": "key invalid"}}))
    assert r["status"] == "error" and "SECRET" not in str(r)
