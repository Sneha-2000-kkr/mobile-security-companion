"""Framework-independent request handlers.

main.py is only a thin FastAPI adapter around `Service`. Keeping the logic here
means it can be unit-tested without a web framework (and swapped to another one).
Each handler returns (http_status, json_body).
"""
from __future__ import annotations

import hmac
import logging
import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

from . import alerts, stats, textscan
from .scanner import ScanConfig
from .telegram_bot import Bot, parse_allowed

log = logging.getLogger("msc")

# Shared by the real server and the test server so CSP regressions are caught in tests.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
       "media-src 'self' blob:; connect-src 'self' https://api.pwnedpasswords.com https://www.cloudflare.com; "
       "manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
       "object-src 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(self), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class RateLimiter:
    def __init__(self, limit: int, window: float = 60.0, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = self.clock()
        if len(self.hits) > 10_000:
            self.hits.clear()
        dq = self.hits[key]
        while dq and now - dq[0] > self.window:
            dq.popleft()
        if len(dq) >= self.limit:
            return False
        dq.append(now)
        return True


@dataclass
class Settings:
    api_token: str = ""
    agent_token: str = ""
    dev_mode: bool = False
    db_path: str = "data/alerts.db"
    trust_proxy: bool = False
    tg_token: str = ""
    tg_allowed: frozenset = field(default_factory=frozenset)
    tg_secret: str = ""
    rate_per_min: int = 30
    push_alerts: bool = True      # send high/critical alerts to the allow-listed Telegram chats

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        return cls(
            api_token=e("API_TOKEN", ""), agent_token=e("AGENT_TOKEN", ""), dev_mode=e("DEV_MODE", "0") == "1",
            db_path=e("ALERTS_DB", "data/alerts.db"), trust_proxy=e("TRUST_PROXY", "0") == "1",
            tg_token=e("TELEGRAM_BOT_TOKEN", ""), tg_allowed=frozenset(parse_allowed(e("TELEGRAM_ALLOWED_CHAT_IDS", ""))),
            tg_secret=e("TELEGRAM_WEBHOOK_SECRET", ""), rate_per_min=int(e("RATE_PER_MIN", "30")), push_alerts=e("PUSH_ALERTS", "1") != "0",
        )


def _eq(a: Optional[str], b: str) -> bool:
    return bool(b) and hmac.compare_digest((a or "").encode(), b.encode())


class Service:
    def __init__(self, settings: Settings, cfg: Optional[ScanConfig] = None, tg_api=None):
        self.s = settings
        self.cfg = cfg or ScanConfig.from_env()
        self.limiter = RateLimiter(settings.rate_per_min)
        self.bot: Optional[Bot] = None
        if settings.tg_token:
            kw = {"api": tg_api} if tg_api else {}
            self.bot = Bot(settings.tg_token, set(settings.tg_allowed), self.cfg, self.limiter, on_scan=self._record, **kw)
        if not settings.api_token and not settings.dev_mode:
            log.warning("API_TOKEN is not set: /api/* will refuse requests (set DEV_MODE=1 for local testing only)")

    def _record(self, verdict: str) -> None:
        try:
            stats.record_scan(self.s.db_path, verdict)
        except Exception:  # dashboard counters must never break a scan
            log.exception("could not record scan counter")

    # ---- auth
    def _check_api(self, token: Optional[str]):
        if self.s.api_token:
            return None if _eq(token, self.s.api_token) else (401, {"error": "bad or missing API token"})
        return None if self.s.dev_mode else (503, {"error": "server has no API_TOKEN configured"})

    # ---- handlers
    def scan(self, text: str, token: Optional[str], ip: str):
        if (err := self._check_api(token)):
            return err
        if not self.limiter.allow(f"scan:{ip}"):
            return 429, {"error": "too many requests, slow down"}
        text = (text or "").strip()
        if not text or len(text) > 4000:
            return 422, {"error": "text must be 1-4000 characters"}
        res = textscan.scan_message(text, self.cfg)
        log.info("scan verdict=%s links=%d", res["verdict"], len(res["links"]))  # never the content
        self._record(res["verdict"])
        return 200, res

    def alert_post(self, body: dict, agent_token: Optional[str]):
        if not self.s.agent_token:
            return 503, {"error": "AGENT_TOKEN not configured"}
        if not _eq(agent_token, self.s.agent_token):
            return 401, {"error": "bad or missing agent token"}
        try:
            new_id = alerts.add_alert(self.s.db_path, str(body.get("source", "")), str(body.get("severity", "info")),
                                      str(body.get("title", "")), str(body.get("detail", "")))
        except ValueError as e:
            return 422, {"error": str(e)}
        self._push(str(body.get("source", "")), str(body.get("severity", "")), str(body.get("title", "")),
                   str(body.get("detail", "")))
        return 201, {"id": new_id}

    def _push(self, source: str, severity: str, title: str, detail: str) -> None:
        """Telegram notification for serious alerts. Plain text, clipped, and it can never fail the request."""
        if not (self.bot and self.s.push_alerts) or severity.lower() not in ("high", "critical"):
            return
        icon = "🚨" if severity.lower() == "critical" else "🔴"
        text = f"{icon} {severity.upper()} alert from {source.strip()[:40]}\n{title.strip()[:120]}"
        if detail.strip():
            text += "\n" + detail.strip()[:200]
        for chat in sorted(self.s.tg_allowed):
            try:
                self.bot._send(chat, text)
            except Exception as e:  # never log the exception text: it can contain the bot token
                log.warning("alert push failed (%s)", type(e).__name__)

    def alerts_list(self, token: Optional[str], limit: int = 50):
        if (err := self._check_api(token)):
            return err
        return 200, {"alerts": alerts.list_alerts(self.s.db_path, limit), "server_time": time.time()}

    def overview(self, token: Optional[str]):
        """Everything the Home dashboard needs in one call. Counts and booleans only — no content."""
        if (err := self._check_api(token)):
            return err
        now = time.time()
        return 200, {
            "server_time": now,
            "scans": stats.summary(self.s.db_path, 7),
            "alerts": alerts.severity_counts(self.s.db_path, now - 7 * 86400),
            "recent_alerts": alerts.list_alerts(self.s.db_path, 4),
            "integrations": {
                "heuristics": True,
                "tls_probe": bool(self.cfg.online),
                "virustotal": bool(self.cfg.vt_key),
                "safe_browsing": bool(self.cfg.gsb_key),
                "telegram": self.bot is not None,
                "telegram_chats": len(self.s.tg_allowed),
            },
        }

    def client_ip(self, direct_ip: str, xff: Optional[str]) -> str:
        """Behind your own reverse proxy (TRUST_PROXY=1) use the last hop it appended; otherwise the socket peer."""
        if self.s.trust_proxy and xff:
            return xff.split(",")[-1].strip()
        return direct_ip

    def whoami(self, token: Optional[str], ip: str):
        if (err := self._check_api(token)):
            return err
        return 200, {"ip": ip}

    def telegram_update(self, update: dict, secret_header: Optional[str]):
        if not self.bot:
            return 503, {"error": "telegram not configured"}
        if not _eq(secret_header, self.s.tg_secret):
            return 401, {"error": "bad webhook secret"}
        self.bot.handle_update(update)
        return 200, {"ok": True}
