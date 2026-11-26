"""Telegram quick-scan bot: forward a suspicious SMS/WhatsApp message, get a verdict.

Two ways to run it:
  * long polling  ->  python -m app.telegram_bot          (simplest, no public URL needed)
  * webhook       ->  POST /telegram/webhook in app.main  (needs HTTPS on your VPS)
Both call Bot.handle_update(), so behaviour is identical.
"""
from __future__ import annotations

import json
import logging
import os
import time
import urllib.request
from typing import Callable, Optional

from . import scanner, textscan
from .scanner import ScanConfig, defang

log = logging.getLogger("msc.telegram")

ICON = {scanner.VERDICT_SAFE: "🟢", scanner.VERDICT_SUSPICIOUS: "🟠", scanner.VERDICT_HIGH: "🔴"}
ADVICE = {
    scanner.VERDICT_SAFE: "No red flags found. That is not a guarantee — if it asks for money, OTP or a password, stop.",
    scanner.VERDICT_SUSPICIOUS: "Be careful. Don't open the link or reply. If it claims to be your bank/courier, open their official app yourself.",
    scanner.VERDICT_HIGH: "DO NOT open it. Never enter passwords, card details or OTPs. Delete the message (and report it, e.g. 1930 / cybercrime.gov.in in India).",
}
HELP = (
    "Forward or paste any suspicious SMS / WhatsApp message or link and I'll check it.\n\n"
    "• I look at links (fake brand names, look-alike letters, shorteners, bad certificates) and scam wording.\n"
    "• Links in my replies are 'defanged' (hxxp, [.]) so you can't tap them by accident.\n"
    "• I never click or open anything on your phone."
)


def tg_api(token: str, method: str, payload: dict, timeout: float = 40.0) -> dict:
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/{method}",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception as e:  # the exception text can contain the URL (= the token), so only log the type
        log.warning("telegram %s failed: %s", method, type(e).__name__)
        return {"ok": False}


def build_reply(text: str, cfg: Optional[ScanConfig] = None) -> str:
    return format_reply(textscan.scan_message(text, cfg))


def format_reply(res: dict) -> str:
    v = res["verdict"]
    lines = [f"{ICON[v]} {v.upper()}  (risk score {res['score']}/100)"]
    for l in res["links"][:3]:
        lines.append(f"\nLink: {defang(l['final_url'])}")
        if len(l["chain"]) > 1:
            lines.append(f"(started as {defang(l['chain'][0])[:80]})")
    if res["top_reasons"]:
        lines.append("\nWhy:")
        lines += [f"- {r['message']}" for r in res["top_reasons"][:5]]
    elif res["links"]:
        lines.append("\nNo red flags found in the link.")
    lines.append("\n" + ADVICE[v])
    modes = sorted({l["mode"] for l in res["links"]})
    if modes:
        lines.append("Checked with: " + ", ".join(modes).replace("offline-heuristics", "offline heuristics"))
    lines += [n for n in res["notes"]]
    return "\n".join(lines)[:3500]


def _message_text(msg: dict) -> str:
    """Visible text PLUS hidden hyperlink targets (text_link entities) — scammers hide URLs behind 'Click here'."""
    text = msg.get("text") or msg.get("caption") or ""
    ents = (msg.get("entities") or []) + (msg.get("caption_entities") or [])
    hidden = [e["url"] for e in ents if e.get("type") == "text_link" and e.get("url")]
    return text + ("\n" + "\n".join(hidden) if hidden else "")


class Bot:
    def __init__(self, token: str, allowed_chat_ids: set[int], cfg: Optional[ScanConfig] = None,
                 limiter=None, api: Callable = tg_api, on_scan: Optional[Callable[[str], None]] = None):
        self.token, self.allowed, self.cfg, self.limiter, self.api = token, allowed_chat_ids, cfg, limiter, api
        self.on_scan = on_scan   # called with the verdict string only (feeds the dashboard counters)

    def _send(self, chat_id: int, text: str):
        self.api(self.token, "sendMessage", {"chat_id": chat_id, "text": text,
                                             "link_preview_options": {"is_disabled": True}})

    def handle_update(self, update: dict) -> Optional[str]:
        msg = update.get("message") or update.get("edited_message")
        if not msg or "chat" not in msg:
            return None
        chat_id = msg["chat"]["id"]
        text = _message_text(msg).strip()
        cmd = text.split()[0].split("@")[0].lower() if text.startswith("/") else ""

        if chat_id not in self.allowed:
            if cmd in ("/start", "/id"):
                reply = (f"This bot is private. Your chat id is {chat_id}.\n"
                         "Add it to TELEGRAM_ALLOWED_CHAT_IDS on the server and restart.")
                self._send(chat_id, reply)
                return reply
            return None  # strangers get silence: no scan oracle
        if cmd in ("/start", "/help"):
            self._send(chat_id, HELP)
            return HELP
        if not text:
            reply = "I can only read text and links. For a QR code, use the app's QR scanner."
            self._send(chat_id, reply)
            return reply
        if self.limiter and not self.limiter.allow(f"tg:{chat_id}"):
            reply = "Slow down a little — try again in a minute."
            self._send(chat_id, reply)
            return reply
        res = textscan.scan_message(text, self.cfg)
        reply = format_reply(res)
        if self.on_scan:
            try:
                self.on_scan(res["verdict"])
            except Exception:  # counters must never break scanning
                log.exception("stats hook failed")
        log.info("scanned a message (len=%d)", len(text))  # never log the content
        self._send(chat_id, reply)
        return reply

    def run_polling(self):  # pragma: no cover - needs the network
        offset = None
        log.info("Telegram polling started")
        while True:
            payload = {"timeout": 30, "allowed_updates": ["message", "edited_message"]}
            if offset is not None:
                payload["offset"] = offset
            data = self.api(self.token, "getUpdates", payload, 45)
            if not data.get("ok"):
                time.sleep(5)
                continue
            for upd in data.get("result", []):
                offset = upd["update_id"] + 1
                try:
                    self.handle_update(upd)
                except Exception:
                    log.exception("update failed")


def parse_allowed(value: str) -> set[int]:
    return {int(x) for x in value.replace(" ", "").split(",") if x.lstrip("-").isdigit()}


if __name__ == "__main__":  # pragma: no cover
    from . import stats
    from .service import RateLimiter
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    tok = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    if not tok:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN first (see .env.example)")
    _db = os.environ.get("ALERTS_DB", "data/alerts.db")
    Bot(tok, parse_allowed(os.environ.get("TELEGRAM_ALLOWED_CHAT_IDS", "")), ScanConfig.from_env(),
        RateLimiter(20), on_scan=lambda v: stats.record_scan(_db, v)).run_polling()
