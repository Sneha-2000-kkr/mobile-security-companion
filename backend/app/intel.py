"""Optional threat-intel lookups (VirusTotal, Google Safe Browsing).

Both are OPTIONAL. With no API key the scanner silently falls back to offline
heuristics. API keys are never logged and never included in returned data.
"""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Callable, Optional

USER_AGENT = "MobileSecurityCompanion/1.0"

HttpJson = Callable[..., tuple]  # (method, url, headers=None, body=None) -> (status|None, dict)


def http_json(method: str, url: str, headers: Optional[dict] = None, body: Optional[dict] = None,
              timeout: float = 6.0) -> tuple[Optional[int], dict]:
    data = json.dumps(body).encode() if body is not None else None
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if body is not None:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read(1_000_000) or b"{}")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read(100_000) or b"{}")
        except Exception:
            payload = {}
        return e.code, payload
    except Exception as e:  # never include the URL: it may contain an API key
        return None, {"error": type(e).__name__}


def vt_lookup(url: str, api_key: str, http: HttpJson = http_json) -> dict:
    """Look up an existing VirusTotal verdict (v3). Does not submit the URL for scanning."""
    uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    status, data = http("GET", f"https://www.virustotal.com/api/v3/urls/{uid}", {"x-apikey": api_key})
    if status == 404:
        return {"source": "virustotal", "status": "unknown"}
    if status != 200:
        return {"source": "virustotal", "status": "error", "detail": f"HTTP {status}" if status else "unreachable"}
    stats = (data.get("data", {}).get("attributes", {}) or {}).get("last_analysis_stats", {}) or {}
    return {
        "source": "virustotal",
        "status": "ok",
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
    }


def gsb_lookup(url: str, api_key: str, http: HttpJson = http_json) -> dict:
    """Google Safe Browsing v4 threatMatches:find."""
    body = {
        "client": {"clientId": "mobile-security-companion", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    status, data = http("POST", f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}", None, body)
    if status != 200:
        return {"source": "safe_browsing", "status": "error", "detail": f"HTTP {status}" if status else "unreachable"}
    matches = data.get("matches") or []
    return {
        "source": "safe_browsing",
        "status": "ok",
        "matched": bool(matches),
        "threats": sorted({m.get("threatType", "UNKNOWN") for m in matches}),
    }
