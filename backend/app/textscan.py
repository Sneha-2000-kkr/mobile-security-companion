"""Scam-wording heuristics + whole-message scanning (links + text)."""
from __future__ import annotations

import re
from typing import Optional

from . import scanner
from .scanner import ScanConfig, VERDICT_HIGH, VERDICT_SAFE, VERDICT_SUSPICIOUS, refang

_URL_RE = re.compile(
    r"(?i)(?:\b(?:https?://|www\.)|(?<![\w@.-])(?:" + "|".join(re.escape(s) for s in sorted(scanner.SHORTENERS)) + r")/)"
    r"[^\s<>\"'()\[\]{}]+"
)
_TRAILING = ".,;:!?)]}'\""

_NEGATION = re.compile(r"(not|n't|never|don't|do not|won't)\s*$", re.I)
_ASK_SECRET = re.compile(
    r"\b(share|send|tell|give|provide|reply with|enter|submit|confirm)\b[^.\n]{0,25}\b(otp|pin|cvv|password|passcode)\b", re.I)

_RULES = [
    ("urgency", re.compile(r"\b(urgent(ly)?|immediately|within \d+ ?(hours?|hrs?|minutes?|mins?)|last chance|final notice|expires? (today|soon|tonight))\b", re.I), 10,
     "Pressure/urgency wording"),
    ("account_threat", re.compile(r"(account|card|sim|kyc|pan|aadhaar|upi|wallet|electricity|connection).{0,40}(block|suspend|deactivat|expire|freez|disconnect|restrict|close)", re.I | re.S), 20,
     "Threatens to block/close an account, card, SIM or service"),
    ("prize", re.compile(r"\b(lottery|jackpot|you (have )?won|prize|gift ?card|congratulations|lucky (draw|winner))\b", re.I), 20,
     "Prize / lottery wording"),
    ("fee", re.compile(r"\b(processing|release|customs|delivery|registration|clearance)\s+(fee|charge)s?\b", re.I), 15,
     "Asks for a small 'fee' to release money, a parcel or a prize"),
    ("parcel", re.compile(r"\b(parcel|package|courier|shipment).{0,40}(held|stuck|failed|undelivered|pending|customs)", re.I | re.S), 10,
     "Fake parcel/delivery problem"),
    ("install_app", re.compile(r"\b(install|download)\b.{0,30}\b(apk|app|application)\b", re.I | re.S), 20,
     "Tells you to install an app from a link"),
    ("callback", re.compile(r"\bcall (us |this number |now |back )?(on |at )?[+\d][\d\s-]{7,}", re.I), 10,
     "Asks you to call a number from the message"),
    ("refund", re.compile(r"\b(refund|cashback|reward points?)\b.{0,40}\b(claim|expire|pending|click|verify)", re.I | re.S), 15,
     "Refund/reward bait"),
    # Hindi written in Latin script ("Hinglish") is common in Indian SMS/WhatsApp scams
    ("hinglish_threat", re.compile(r"(account|khata|card|sim|kyc|bijli|connection|bank).{0,40}\b(band ho|bandh ho|block ho|kat jay|kat di|kat dega|suspend ho)", re.I | re.S), 20,
     "Threatens to block/cut off your account or service (Hinglish)"),
    ("hinglish_urgency", re.compile(r"\b(turant|abhi|jaldi)\b[^.\n]{0,30}\b(kyc|update|verify|click|link|pay|bill)\b", re.I), 10,
     "Pressure/urgency wording (Hinglish)"),
    ("challan", re.compile(r"\b(e-?challan|traffic (challan|fine)|challan)\b.{0,60}\b(pending|unpaid|pay|due|court|notice|overdue)", re.I | re.S), 20,
     "Fake traffic fine / e-challan demand"),
    ("job_scam", re.compile(r"\b(work from home|part[- ]time job|online job)\b.{0,80}\b(earn|per day|daily|salary|rs\.?|inr)|\bearn\b.{0,20}(rs\.?|₹|\$)\s?\d[\d,]*.{0,20}\b(per day|daily|a day)", re.I | re.S), 20,
     "Too-good-to-be-true job offer"),
    ("remote_access", re.compile(r"\b(install|download|open)\b.{0,40}\b(anydesk|teamviewer|quick ?support|ammyy|rustdesk|airdroid)\b", re.I | re.S), 25,
     "Asks you to install a remote-control app (gives scammers your screen)"),
    ("investment_scam", re.compile(r"\b(guaranteed|assured|fixed)\b.{0,30}\b(returns?|profits?)\b|\d+ ?% (returns?|profits?).{0,20}\b(daily|weekly|per day)", re.I | re.S), 20,
     "Guaranteed-returns investment bait"),
]


def extract_urls(text: str) -> list[str]:
    seen, out = set(), []
    for m in _URL_RE.finditer(refang(text)):
        u = m.group(0).rstrip(_TRAILING)
        if u and u.lower() not in seen:
            seen.add(u.lower())
            out.append(u)
    return out


def analyze_text(text: str) -> dict:
    """Wording-only score (0..60) with human-readable reasons."""
    reasons: list[dict] = []
    for m in _ASK_SECRET.finditer(text):
        if _NEGATION.search(text[max(0, m.start() - 14): m.start()]):
            continue  # "do not share your OTP" is a warning, not a scam
        reasons.append({"code": "asks_secret", "points": 30, "message": "Asks you to share an OTP / PIN / password"})
        break
    for code, rx, pts, msg in _RULES:
        if rx.search(text):
            reasons.append({"code": code, "points": pts, "message": msg})
    score = min(60, sum(r["points"] for r in reasons))
    return {"score": score, "reasons": sorted(reasons, key=lambda r: -r["points"])}


def _verdict(score: int) -> str:
    if score >= scanner.HIGH_AT:
        return VERDICT_HIGH
    if score >= scanner.SUSPICIOUS_AT:
        return VERDICT_SUSPICIOUS
    return VERDICT_SAFE


def scan_message(text: str, cfg: Optional[ScanConfig] = None, max_urls: int = 5) -> dict:
    """Scan everything in a forwarded message: each link plus the surrounding wording."""
    cfg = cfg or ScanConfig.from_env()
    urls = extract_urls(text)
    links = [scanner.scan_url(u, cfg) for u in urls[:max_urls]]
    words = analyze_text(text)
    url_score = max((l["score"] for l in links), default=0)
    score = min(100, url_score + words["score"] // 2) if links else words["score"]
    # A confirmed-bad link can never be diluted by calm wording.
    if any(l["verdict"] == VERDICT_HIGH for l in links):
        score = max(score, scanner.HIGH_AT)
    merged: list[dict] = []
    for l in links:
        merged += [dict(r, link=l["final_url"]) for r in l["reasons"] if r["points"] > 0]
    merged += words["reasons"]
    merged.sort(key=lambda r: -r["points"])
    notes = []
    if not links:
        notes.append("No link found — judged on wording only")
    if len(urls) > max_urls:
        notes.append(f"Only the first {max_urls} of {len(urls)} links were scanned")
    return {
        "verdict": _verdict(score),
        "score": score,
        "links": links,
        "text_reasons": words["reasons"],
        "top_reasons": merged[:6],
        "notes": notes,
    }
