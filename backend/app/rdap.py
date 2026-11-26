"""Domain-age lookup via RDAP (the modern WHOIS). Optional, fail-open, never raises.

Newly registered domains are one of the strongest phishing signals, and the one that
reputation databases lack for brand-new campaigns. Only the *registered domain* is
sent to the RDAP bootstrap service (rdap.org), never the full URL or any user text.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Callable, Optional

from . import intel

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RDAP_BASE = "https://rdap.org/domain/"


def _ascii_domain(domain: str) -> Optional[str]:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or len(d) > 253 or "." not in d:
        return None
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = d.split(".")
    if not all(_LABEL.match(lab) for lab in labels) or labels[-1].isdigit():
        return None   # rejects spaces, slashes, '?', IP addresses, bare names, over-long labels
    return d


def registration_age_days(domain: str, http: Callable = intel.http_json,
                          now: Optional[dt.datetime] = None) -> Optional[int]:
    """Days since registration, or None when unknown (error, missing event, junk data)."""
    d = _ascii_domain(domain)
    if d is None:
        return None
    try:
        status, body = http("GET", RDAP_BASE + d, {"Accept": "application/rdap+json"})
    except Exception:
        return None
    if status != 200 or not isinstance(body, dict) or not isinstance(body.get("events"), list):
        return None
    for ev in body["events"]:
        if isinstance(ev, dict) and ev.get("eventAction") == "registration":
            try:
                when = dt.datetime.fromisoformat(str(ev.get("eventDate", "")).replace("Z", "+00:00"))
            except ValueError:
                return None
            if when.tzinfo is None:
                when = when.replace(tzinfo=dt.timezone.utc)
            now = now or dt.datetime.now(dt.timezone.utc)
            return max(0, (now - when).days)
    return None
