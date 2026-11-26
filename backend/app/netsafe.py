"""Network safety helpers: SSRF guard, short-link expansion, TLS probe.

Everything here talks to the network on behalf of a *user-supplied* URL, so the
first rule is: never let that URL point us at our own internal network (SSRF).
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Callable, Optional
from urllib.parse import urljoin, urlsplit

USER_AGENT = "MobileSecurityCompanion/1.0 (link-safety-scan)"
MAX_HOPS = 5
REDIRECT_CODES = (301, 302, 303, 307, 308)


def _default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def is_public_host(host: Optional[str], resolver: Callable[[str], list[str]] = _default_resolver) -> bool:
    """True only if *every* address the host resolves to is a public, global IP.

    Blocks loopback, RFC1918, link-local (cloud metadata 169.254.169.254),
    CGNAT, multicast, unspecified, and names like localhost / *.internal.
    Unresolvable hosts are treated as not public (fail closed).
    """
    if not host:
        return False
    h = host.strip("[]").lower().rstrip(".")
    if h == "localhost" or h.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")):
        return False
    try:
        ips = [ipaddress.ip_address(h)]
    except ValueError:
        try:
            ips = [ipaddress.ip_address(x.split("%")[0]) for x in resolver(h)]
        except (OSError, ValueError):
            return False
    if not ips:
        return False
    for ip in ips:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            return False
    return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Stop urllib from following redirects so we can vet each hop ourselves."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def fetch_once(url: str, timeout: float = 4.0) -> tuple[Optional[int], Optional[str], Optional[str]]:
    """GET one URL without following redirects. Returns (status, Location, error)."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:  # body is never read
            return resp.status, resp.headers.get("Location"), None
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location") if e.headers else None
        e.close()
        return e.code, loc, None
    except Exception as e:  # URLError, timeout, ssl errors ...
        return None, None, type(e).__name__


def expand(
    url: str,
    fetch: Callable[[str], tuple] = fetch_once,
    is_public: Callable[[Optional[str]], bool] = is_public_host,
    max_hops: int = MAX_HOPS,
) -> dict:
    """Follow a redirect chain hop by hop, re-checking SSRF safety at every hop."""
    chain = [url]
    cur = url
    for _ in range(max_hops):
        if not is_public(urlsplit(cur).hostname):
            return {"chain": chain, "blocked": True, "error": None}
        status, loc, err = fetch(cur)
        if err:
            return {"chain": chain, "blocked": False, "error": err}
        if status in REDIRECT_CODES and loc:
            nxt = urljoin(cur, loc)
            if urlsplit(nxt).scheme not in ("http", "https"):
                return {"chain": chain, "blocked": False, "error": "non-http redirect"}
            chain.append(nxt)
            cur = nxt
            continue
        return {"chain": chain, "blocked": False, "error": None}
    return {"chain": chain, "blocked": False, "error": "too many redirects"}


def check_tls(host: str, port: int = 443, timeout: float = 4.0) -> dict:
    """Do a verified TLS handshake. ok=True valid, ok=False invalid cert, ok=None unknown."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
        days_left = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
        return {"ok": True, "days_left": days_left, "error": None}
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "days_left": None, "error": e.verify_message or "certificate verification failed"}
    except ssl.SSLError as e:
        return {"ok": False, "days_left": None, "error": e.reason or "TLS error"}
    except OSError as e:
        return {"ok": None, "days_left": None, "error": type(e).__name__}
