import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from app import netsafe
from app.netsafe import check_tls, expand, is_public_host


@pytest.mark.parametrize("host", [
    "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9", "169.254.169.254",   # cloud metadata endpoint!
    "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "::ffff:127.0.0.1", "localhost", "foo.localhost",
    "printer.local", "db.internal", "router.lan", "", None,
])
def test_non_public_hosts_are_blocked(host):
    assert not is_public_host(host, resolver=lambda h: ["127.0.0.1"])


@pytest.mark.parametrize("host", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_ips_allowed(host):
    assert is_public_host(host)


def test_name_resolving_to_private_ip_is_blocked():
    assert not is_public_host("evil.example", resolver=lambda h: ["10.1.2.3"])


def test_dns_rebinding_style_mixed_records_are_blocked():
    assert not is_public_host("evil.example", resolver=lambda h: ["93.184.216.34", "127.0.0.1"])


def test_obfuscated_decimal_ip_is_blocked_via_resolution():
    assert not is_public_host("2130706433", resolver=lambda h: ["127.0.0.1"])


def test_unresolvable_fails_closed():
    def nxdomain(h):
        raise socket.gaierror("nope")

    assert not is_public_host("does-not-exist.example", resolver=nxdomain)


def test_public_name_allowed():
    assert is_public_host("example.org", resolver=lambda h: ["93.184.216.34"])


# ------------------------------------------------------------------ expand()
def _public(h):
    return h not in ("169.254.169.254", "localhost")


def test_expand_follows_chain_including_relative_redirects():
    table = {
        "https://bit.ly/a": (301, "https://t.co/b", None),
        "https://t.co/b": (302, "/final", None),
        "https://t.co/final": (200, None, None),
    }
    res = expand("https://bit.ly/a", fetch=lambda u: table[u], is_public=_public)
    assert res["chain"] == ["https://bit.ly/a", "https://t.co/b", "https://t.co/final"]
    assert res["error"] is None and not res["blocked"]


def test_expand_refuses_to_follow_redirect_into_private_network():
    fetched = []

    def fetch(u):
        fetched.append(u)
        return 302, "http://169.254.169.254/latest/meta-data/", None

    res = expand("https://bit.ly/evil", fetch=fetch, is_public=_public)
    assert res["blocked"] is True
    assert fetched == ["https://bit.ly/evil"]            # the metadata URL itself was never requested
    assert res["chain"][-1] == "http://169.254.169.254/latest/meta-data/"


def test_expand_stops_redirect_loops():
    res = expand("https://a.example/x", fetch=lambda u: (302, "https://a.example/x", None), is_public=lambda h: True, max_hops=4)
    assert res["error"] == "too many redirects" and len(res["chain"]) == 5


def test_expand_rejects_non_http_redirect():
    res = expand("https://a.example/x", fetch=lambda u: (302, "javascript:alert(1)", None), is_public=lambda h: True)
    assert res["error"] == "non-http redirect"


def test_expand_reports_network_error():
    res = expand("https://a.example/x", fetch=lambda u: (None, None, "URLError"), is_public=lambda h: True)
    assert res["error"] == "URLError" and res["chain"] == ["https://a.example/x"]


# ------------------------------------------------------------------ check_tls() against a real local TLS server
@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not available")
def test_check_tls_detects_self_signed_certificate(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        try:
            conn, _ = srv.accept()
            with ctx.wrap_socket(conn, server_side=True):
                pass
        except Exception:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    res = check_tls("localhost", port, timeout=3)
    srv.close()
    assert res["ok"] is False and "self" in (res["error"] or "").lower()


def test_check_tls_unreachable_is_unknown_not_invalid():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                           # nothing listens here now
    assert check_tls("127.0.0.1", port, timeout=1)["ok"] is None


def test_fetch_once_does_not_follow_redirects():
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    status, loc, err = netsafe.fetch_once(f"http://127.0.0.1:{srv.server_address[1]}/", timeout=3)
    srv.server_close()
    assert (status, loc, err) == (302, "http://169.254.169.254/", None)
