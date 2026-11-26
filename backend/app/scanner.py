"""URL phishing heuristics + optional online enrichment.

Design: every check adds a `Finding(points, code, message)`. The final score is
the capped sum, mapped to Safe / Suspicious / High-Risk Phishing. All static
checks are pure functions (no network) so they are easy to unit test.
"""
from __future__ import annotations

import ipaddress
import os
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import parse_qs, urlsplit

from . import intel, netsafe, rdap

VERDICT_SAFE = "Safe"
VERDICT_SUSPICIOUS = "Suspicious"
VERDICT_HIGH = "High-Risk Phishing"
SUSPICIOUS_AT = 25
HIGH_AT = 60


@dataclass
class Finding:
    points: int
    code: str
    message: str


# --------------------------------------------------------------------------- data
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "zip", "mov", "work", "support",
    "country", "kim", "loan", "men", "party", "review", "stream", "download", "racing", "win",
    "bid", "cyou", "icu", "buzz", "rest", "monster", "sbs", "cfd", "vip",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "tiny.cc", "s.id", "lnkd.in", "amzn.to", "t.ly", "bl.ink", "v.gd", "u.to",
}

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "org.in", "net.in",
    "gov.in", "ac.in", "nic.in", "co.jp", "com.br", "co.za", "com.cn", "com.sg", "com.my", "co.nz",
    "com.pk", "com.bd", "com.hk", "com.mx", "com.tr", "ne.jp", "or.jp",
}

COMMON_TLDS = {"com", "co.in", "in", "co.uk", "ca", "de", "fr", "com.au", "co.jp", "it", "es", "nl", "com.br"}

KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "confirm", "wallet", "kyc",
            "otp", "bank", "password", "suspend", "unlock", "refund")

BAD_EXTENSIONS = (".apk", ".exe", ".scr", ".msi", ".bat", ".jar", ".dmg", ".ipa")
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file", "intent", "blob", "content", "search-ms", "ms-msdt"}


@dataclass(frozen=True)
class Brand:
    domains: frozenset
    family: bool = False      # same name across many ccTLDs (google.de, amazon.in ...)
    weight: int = 35          # points for "uses brand name on an unrelated domain"


def _b(*domains, family=False, weight=35):
    return Brand(frozenset(domains), family, weight)


BRANDS: dict[str, Brand] = {
    "paypal": _b("paypal.com", "paypal.me"),
    "google": _b("google.com", "gstatic.com", "googleapis.com", "goo.gl", family=True),
    "gmail": _b("gmail.com"),
    "youtube": _b("youtube.com", "youtu.be"),
    "microsoft": _b("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "windows.com"),
    "apple": _b("apple.com", "icloud.com", weight=20),
    "amazon": _b("amazon.com", "amazonaws.com", "amzn.to", family=True),
    "netflix": _b("netflix.com"),
    "facebook": _b("facebook.com", "fb.com", "fb.me"),
    "instagram": _b("instagram.com"),
    "whatsapp": _b("whatsapp.com", "whatsapp.net", "wa.me"),
    "telegram": _b("telegram.org", "t.me", "telegram.me"),
    "linkedin": _b("linkedin.com", "lnkd.in"),
    "dropbox": _b("dropbox.com"),
    "dhl": _b("dhl.com", "dhl.de"),
    "fedex": _b("fedex.com"),
    # India-focused (common in SMS phishing)
    "paytm": _b("paytm.com", "paytmbank.com"),
    "phonepe": _b("phonepe.com"),
    "sbi": _b("sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "sbilife.co.in", "sbi.bank.in"),
    "hdfc": _b("hdfcbank.com", "hdfc.com", "hdfclife.com", "hdfcergo.com", "hdfcsec.com", "hdfcfund.com"),
    "icici": _b("icicibank.com", "icicilombard.com", "iciciprulife.com", "icicidirect.com", "icicisecurities.com"),
    "kotak": _b("kotak.com"),
    "irctc": _b("irctc.co.in"),
    "uidai": _b("uidai.gov.in"),
    "incometax": _b("incometax.gov.in", "incometaxindia.gov.in"),
    "flipkart": _b("flipkart.com"),
    "airtel": _b("airtel.in", "airtel.com"),
    "jio": _b("jio.com", "jiocinema.com", "jiomart.com"),
    "parivahan": _b("parivahan.gov.in"),          # fake e-challan / traffic-fine SMS
    "digilocker": _b("digilocker.gov.in"),
    "epfo": _b("epfindia.gov.in", "epfindia.com"),
    "swiggy": _b("swiggy.com", "swiggy.in"),
    "zomato": _b("zomato.com"),
    "myntra": _b("myntra.com"),
    # global
    "coinbase": _b("coinbase.com"),
    "binance": _b("binance.com", "binance.us"),
    "docusign": _b("docusign.com", "docusign.net"),
    "spotify": _b("spotify.com", "scdn.co"),
    "ebay": _b("ebay.com", "ebay.in", family=True),
    "adobe": _b("adobe.com"),
    "usps": _b("usps.com"),
    "wellsfargo": _b("wellsfargo.com"),
    "bankofamerica": _b("bankofamerica.com"),
    "steam": _b("steampowered.com", "steamcommunity.com", weight=20),   # ordinary word too
    "zoom": _b("zoom.us", "zoom.com", weight=20),                        # ordinary word too
}

# Real sites whose names sit one edit away from a bigger brand (the classic false positives).
# Matched against the REGISTERED domain only, so "paypay.com.evil.tk" gets no trust.
# Users can extend this with the SAFE_DOMAINS environment variable.
KNOWN_LOOKALIKES = frozenset({"paypay.com", "paypay.ne.jp", "paypay-corp.co.jp"})
GOV_IN_BRANDS = {"uidai", "incometax", "parivahan", "digilocker", "epfo"}

_CONFUSABLES = str.maketrans({
    # Cyrillic / Greek / misc look-alikes -> Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "ӏ": "l", "һ": "h", "ν": "v", "ο": "o", "α": "a", "ρ": "p", "ı": "i", "ℓ": "l",
    # digit / symbol leetspeak
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "!": "i", "|": "l",
})


# --------------------------------------------------------------------------- helpers
def skeleton(s: str) -> str:
    """Collapse look-alike characters so 'paypa1', 'раураl' and 'paypal' compare equal."""
    s = unicodedata.normalize("NFKC", s.lower()).translate(_CONFUSABLES)
    return s.replace("rn", "m").replace("vv", "w")


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transposition)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def decode_idna(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return host


def registered_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _scripts(label: str) -> set[str]:
    out = set()
    for ch in label:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return out


def _safe_split(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _port(p):
    try:
        return p.port
    except ValueError:
        return None


def _hostname(url: str) -> str:
    p = _safe_split(url)
    try:
        return (p.hostname or "").lower() if p else ""
    except ValueError:
        return ""


def _parse_ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


_NUMERIC_HOST = re.compile(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", re.I)


def refang(s: str) -> str:
    return (s.replace("hxxp", "http").replace("HXXP", "HTTP").replace("[.]", ".").replace("(.)", ".")
            .replace("[:]", ":"))


def defang(url: str) -> str:
    """Make a URL unclickable for display in chat apps."""
    return re.sub(r"(?i)http", "hxxp", url).replace(".", "[.]")


def normalize(raw: str) -> tuple[Optional[str], bool, Optional[str]]:
    """Returns (url, had_explicit_scheme, dangerous_scheme_or_None)."""
    s = refang(raw.strip().strip("<>\"'"))
    if not s:
        return None, False, None
    m = re.match(r"^([a-z][a-z0-9+.-]*):", s, re.I)
    if m and m.group(1).lower() in DANGEROUS_SCHEMES:
        return s, True, m.group(1).lower()
    if re.match(r"^https?://", s, re.I):
        return s, True, None
    if s.startswith("//"):
        return "https:" + s, False, None
    if re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I):
        return s, True, "unsupported"
    return "https://" + s, False, None


# --------------------------------------------------------------------------- redirect unwrapping
_REDIRECTORS = [
    (re.compile(r"^(www\.)?google\.(com|co\.in|co\.uk|ca|de|fr|com\.au|co\.jp)$"), "/url", ("q", "url")),
    (re.compile(r"^(l|lm)\.facebook\.com$"), "/l.php", ("u",)),
    (re.compile(r"^(www\.)?youtube\.com$"), "/redirect", ("q",)),
    (re.compile(r"^(www\.)?linkedin\.com$"), "/redir/redirect", ("url",)),
    (re.compile(r"^[a-z0-9-]+\.safelinks\.protection\.outlook\.com$"), "/", ("url",)),
    (re.compile(r"^duckduckgo\.com$"), "/l/", ("uddg",)),
]


def unwrap_once(url: str) -> Optional[str]:
    """If url is a *genuine* trusted redirector link, return the embedded destination."""
    try:
        p = urlsplit(url)
    except ValueError:
        return None
    host = (p.hostname or "").lower()
    for rx, path, params in _REDIRECTORS:
        if rx.match(host) and p.path.startswith(path):
            qs = parse_qs(p.query)
            for key in params:
                for v in qs.get(key, []):
                    v = v.strip()
                    if re.match(r"^https?://", v, re.I):
                        return v
    return None


# --------------------------------------------------------------------------- static analysis
def _is_legit(brand: str, info: Brand, reg: str) -> bool:
    if reg in info.domains or reg.endswith(".gov.in") and brand in GOV_IN_BRANDS:
        return True
    if info.family:
        label, _, tld = reg.partition(".")
        return label == brand and tld in COMMON_TLDS
    return False


def brand_finding(uhost: str, reg: str) -> Optional[Finding]:
    """Strongest brand-impersonation signal for this host, or None."""
    labels = uhost.split(".")
    reg_parts = reg.split(".")
    sub_labels = labels[: len(labels) - len(reg_parts)]
    reg_label = reg_parts[0]
    reg_tokens = [t for t in re.split(r"[-_]", reg_label) if t] + [reg_label]
    best: Optional[Finding] = None

    def consider(f: Finding):
        nonlocal best
        if best is None or f.points > best.points:
            best = f

    for brand, info in BRANDS.items():
        if _is_legit(brand, info, reg):
            continue
        for tok in reg_tokens:
            sk = skeleton(tok)
            if tok == brand:
                consider(Finding(info.weight, "brand_mismatch",
                                 f"Uses the name '{brand}' but is not the real {brand} website"))
            elif sk == brand or (len(brand) >= 6 and osa_distance(tok, brand) == 1):
                consider(Finding(50, "typosquat", f"Looks like a fake of '{brand}' ('{tok}' imitates '{brand}')"))
            elif len(brand) >= 4 and brand in tok:
                consider(Finding(info.weight, "brand_mismatch",
                                 f"Contains the name '{brand}' but is not the real {brand} website"))
            elif len(brand) >= 4 and brand in sk:
                consider(Finding(50, "typosquat", f"Disguised '{brand}' look-alike ('{tok}')"))
        for lab in sub_labels:
            if lab == brand or skeleton(lab) == brand:
                consider(Finding(45, "brand_subdomain",
                                 f"'{brand}' appears only as a subdomain of an unrelated site ({reg})"))
    return best


def analyze_static(url: str, explicit_scheme: bool = True, safe_domains: frozenset = frozenset()) -> list[Finding]:
    """Pure, offline checks on a single URL."""
    f: list[Finding] = []
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower().rstrip(".")
        port = p.port
    except ValueError:
        return [Finding(40, "malformed", "Malformed URL")]
    if not host:
        return [Finding(40, "malformed", "No hostname in URL")]

    if p.scheme == "http" and explicit_scheme:
        f.append(Finding(15, "http", "Not encrypted (plain http, not https) — anything typed could be read in transit"))
    if p.username is not None or "@" in p.netloc:
        looks_like_domain = "." in (p.username or "")
        f.append(Finding(45 if looks_like_domain else 35, "userinfo",
                         "Contains '@' — the real site is whatever comes AFTER the @"
                         + (" (the part before it is dressed up to look like a website)" if looks_like_domain else "")))
    if port not in (None, 80, 443):
        f.append(Finding(10, "odd_port", f"Unusual port :{port}"))
    if len(url) > 150:
        f.append(Finding(5, "long_url", "Very long URL"))

    path_l = (p.path or "").lower()
    if path_l.endswith(BAD_EXTENSIONS):
        f.append(Finding(45, "download", "Links straight to an installable/executable file (e.g. .apk)"))

    ip = _parse_ip(host)
    if ip is not None:
        f.append(Finding(35, "ip_host", "Uses a raw IP address instead of a domain name"))
        return f
    if _NUMERIC_HOST.fullmatch(host):
        f.append(Finding(45, "ip_obfuscated", "Hostname is an obfuscated IP number (decimal/hex/octal)"))
        return f

    uhost = decode_idna(host)
    labels = uhost.split(".")
    reg = registered_domain(uhost)
    tld = labels[-1]

    if any(ord(c) > 127 for c in uhost) or "xn--" in host:
        f.append(Finding(20, "idn", "Domain uses international (non-ASCII/punycode) characters"))
        if any(len(_scripts(lab)) > 1 for lab in labels):
            f.append(Finding(25, "mixed_script", "Mixes alphabets in one word (e.g. Cyrillic + Latin) — classic homograph trick"))

    if reg in KNOWN_LOOKALIKES or reg in safe_domains:
        f.append(Finding(0, "allowlisted", f"{reg} is on the known-good look-alike list"))
    else:
        bf = brand_finding(uhost, reg)
        if bf:
            f.append(bf)

    if tld in SUSPICIOUS_TLDS:
        f.append(Finding(20, "suspicious_tld", f"Ending '.{tld}' is heavily abused for scams"))
    if reg in SHORTENERS:
        f.append(Finding(10, "shortener", "Link shortener hides the real destination"))
    if len(labels) - len(reg.split(".")) >= 4:
        f.append(Finding(10, "deep_subdomain", "Unusually many subdomains"))
    if uhost.count("-") >= 3:
        f.append(Finding(10, "many_hyphens", "Many hyphens in the domain"))
    hay = host + path_l
    hits = [k for k in KEYWORDS if k in hay]
    if hits:
        f.append(Finding(10, "keywords", "Sensitive words in the link: " + ", ".join(hits[:3])))
    return f


# --------------------------------------------------------------------------- orchestration
@dataclass
class ScanConfig:
    online: bool = True
    vt_key: str = ""
    gsb_key: str = ""
    expand_fn: Callable = netsafe.expand
    tls_fn: Callable = netsafe.check_tls
    http_json: Callable = intel.http_json
    is_public: Callable = netsafe.is_public_host
    check_age: bool = True                       # RDAP domain-age lookup (online mode only)
    safe_domains: frozenset = frozenset()        # extra known-good registered domains

    @classmethod
    def from_env(cls) -> "ScanConfig":
        return cls(
            online=os.environ.get("SCAN_ONLINE", "1") != "0",
            vt_key=os.environ.get("VIRUSTOTAL_API_KEY", ""),
            gsb_key=os.environ.get("SAFE_BROWSING_API_KEY", ""),
            check_age=os.environ.get("DOMAIN_AGE", "1") != "0",
            safe_domains=frozenset(d.strip().lower() for d in os.environ.get("SAFE_DOMAINS", "").split(",") if d.strip()),
        )


def _age_finding(host: str, cfg: "ScanConfig", findings: list, notes: list) -> None:
    """Newly registered domains are a strong phishing signal; lookup failure is a note, never a penalty."""
    uhost = decode_idna(host.lower().rstrip("."))
    if _parse_ip(uhost) is not None or _NUMERIC_HOST.fullmatch(uhost):
        return
    reg = registered_domain(uhost)
    if reg in KNOWN_LOOKALIKES or reg in cfg.safe_domains or any(reg in b.domains for b in BRANDS.values()):
        return
    try:
        days = rdap.registration_age_days(reg, cfg.http_json)
    except Exception:  # never let a lookup break a scan
        days = None
    if days is None:
        notes.append("Could not determine the domain's age")
        return
    pts = 40 if days < 7 else 30 if days < 30 else 15 if days < 90 else 0
    if pts:
        findings.append(Finding(pts, "new_domain", f"Domain was registered only {days} day{'s' if days != 1 else ''} ago"))


def _verdict(score: int) -> str:
    if score >= HIGH_AT:
        return VERDICT_HIGH
    if score >= SUSPICIOUS_AT:
        return VERDICT_SUSPICIOUS
    return VERDICT_SAFE


def _result(raw, verdict, score, final, chain, findings, intel_res, mode, notes) -> dict:
    ordered = sorted(findings, key=lambda x: -x.points)
    return {
        "input": raw[:300],
        "verdict": verdict,
        "score": score,
        "final_url": final,
        "chain": chain,
        "reasons": [{"code": x.code, "points": x.points, "message": x.message} for x in ordered],
        "intel": intel_res or None,
        "mode": mode,
        "notes": notes,
    }


def scan_url(raw: str, cfg: Optional[ScanConfig] = None) -> dict:
    cfg = cfg or ScanConfig.from_env()
    notes: list[str] = []
    findings: list[Finding] = []
    url, explicit, danger = normalize(raw)
    if url is None:
        return _result(raw, VERDICT_SAFE, 0, "", [], [], None, "offline-heuristics", ["Empty input"])
    if danger:
        pts = 100 if danger in DANGEROUS_SCHEMES else 30
        msg = (f"'{danger}:' links run code or open local content, not a website" if pts == 100
               else f"Unsupported link type ({danger})")
        findings.append(Finding(pts, "bad_scheme", msg))
        return _result(raw, _verdict(pts), pts, url, [url], findings, None, "offline-heuristics", notes)

    chain = [url]
    target = url
    shortener_flagged = False
    for _ in range(4):
        nxt = unwrap_once(target)
        if nxt:
            findings.append(Finding(0, "unwrapped", f"Wrapped in a {_hostname(target)} redirect — judging the real destination"))
            chain.append(nxt)
            target, explicit = nxt, True
            continue
        host = _hostname(target)
        if host and registered_domain(host) in SHORTENERS:
            if not shortener_flagged:
                findings.append(Finding(10, "shortener", "Link shortener hides the real destination"))
                shortener_flagged = True
            if cfg.online:
                res = cfg.expand_fn(target, is_public=cfg.is_public)
                if len(res["chain"]) > 1:
                    chain.extend(res["chain"][1:])
                    target, explicit = res["chain"][-1], True
                    notes.append(f"Expanded short link ({len(res['chain']) - 1} redirect(s))")
                    continue
                notes.append("Could not expand the short link" + (f" ({res['error']})" if res.get("error") else ""))
            else:
                notes.append("Offline mode: short link not expanded")
        break

    # Static checks apply to the FINAL destination (the outer shortener flag was added above).
    for fd in analyze_static(target, explicit, cfg.safe_domains):
        if fd.code == "shortener" and shortener_flagged:
            continue
        findings.append(fd)

    p = _safe_split(target)
    if p is None:   # malformed: analyze_static already reported it
        score = min(100, sum(x.points for x in findings))
        return _result(raw, _verdict(score), score, target, chain, findings, None, "offline-heuristics", notes)
    host = _hostname(target)
    intel_res: dict = {}
    mode = "offline-heuristics"
    if cfg.online and host and p.scheme in ("http", "https"):
        if cfg.is_public(host):
            mode = "online"
            if p.scheme == "https":
                tls = cfg.tls_fn(host, _port(p) or 443)
                intel_res["tls"] = tls
                if tls.get("ok") is False:
                    findings.append(Finding(35, "bad_cert", f"Invalid SSL certificate: {tls.get('error')}"))
                elif tls.get("ok") is None:
                    notes.append("Could not complete a TLS handshake (host unreachable?)")
            if cfg.check_age:
                _age_finding(host, cfg, findings, notes)
            if cfg.vt_key:
                vt = intel.vt_lookup(target, cfg.vt_key, cfg.http_json)
                intel_res["virustotal"] = vt
                if vt.get("status") == "ok":
                    mal, sus = vt["malicious"], vt["suspicious"]
                    if mal >= 3:
                        findings.append(Finding(70, "vt_malicious", f"VirusTotal: {mal} engines flag this as malicious"))
                    elif mal or sus:
                        findings.append(Finding(25, "vt_suspicious", f"VirusTotal: {mal} malicious / {sus} suspicious"))
            if cfg.gsb_key:
                gsb = intel.gsb_lookup(target, cfg.gsb_key, cfg.http_json)
                intel_res["safe_browsing"] = gsb
                if gsb.get("matched"):
                    findings.append(Finding(80, "gsb_match", "Google Safe Browsing lists this URL: " + ", ".join(gsb["threats"])))
            if cfg.vt_key or cfg.gsb_key:
                mode = "online+intel"
            else:
                notes.append("No VirusTotal/Safe Browsing key set: heuristics + TLS check only")
        else:
            findings.append(Finding(20, "private_target", "Points at a private/internal address — not fetched"))
            notes.append("Skipped network checks: target is not a public host")
    else:
        notes.append("Offline heuristics only")

    score = min(100, sum(x.points for x in findings))
    if not any(x.points for x in findings):
        findings.append(Finding(0, "clean", "No red flags found (this is not a guarantee of safety)"))
    return _result(raw, _verdict(score), score, target, chain, findings, intel_res, mode, notes)
