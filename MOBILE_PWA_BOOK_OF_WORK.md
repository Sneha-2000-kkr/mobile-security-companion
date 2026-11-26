---
title: "Aegis Mobile Security — Book of Work"
subtitle: "A beginner's guide to building a PWA + Telegram bot for personal phone safety"
---

# Aegis Mobile Security — Book of Work

**Who this is for:** you are learning application security (AppSec) and DevSecOps, and you want a *real* project that protects your own phone while teaching you how security software is designed, tested and shipped.

**What you built:** three cooperating pieces.

| Piece | What it is | One-line job |
|---|---|---|
| **Mobile PWA** (`pwa/`) | A web app that installs on your home screen | An enterprise-style security console: posture dashboard, link/QR shield, password vault, device health, alert feed |
| **Scanner API** (`backend/`) | A small Python (FastAPI) server | Decides "Safe / Suspicious / High-Risk Phishing" and stores alerts |
| **Telegram bot** (`backend/app/telegram_bot.py`) | A bot that lives in your Telegram | Forward a scary SMS/WhatsApp message → get a verdict in seconds |

**How to read this book.** Read Part 1 for the big picture, Part 2 for *why* things are the way they are (this is the most valuable part for learning), Part 3 to see how everything is proven to work, and Part 4 when you are ready to install it. Every term in **bold** is explained in the glossary in Part 5.

## What is verified, and what is not (read this first)

Honesty about testing is itself a security skill. Here is exactly what was run when this project was produced.

| Area | Status |
|---|---|
| Phishing/URL heuristics, SSRF guard, redirect expansion, threat-intel parsing (mocked), text scanning, auth, rate limits, alert store, Telegram logic | **Run — 195 pytest tests pass** (incl. the overview endpoint, allow-list, domain-age, wording rules and Telegram alert push) |
| `password.js` strength estimator (now with a dictionary-word passphrase model) and k-anonymity request shape (Node, mocked HIBP) | **Run — passes** |
| Domain-age lookup (RDAP) and Telegram alert push | **Run against mocks only** — no real rdap.org or Telegram call was made (no outbound network in the build sandbox) |
| PWA in headless Chrome: rendering, manifest/icons, service-worker precache, **offline app shell**, **offline alert cache**, XSS safety, password privacy (every network request inspected) | **Run — 23 Playwright tests pass** (incl. dashboard numbers, token-less state, desktop rail, on-device history privacy) |
| Tests deliberately broken to prove they can fail, re-run **after the redesign** (hash prefix widened to 8 chars, offline fallback removed, `textContent`→`innerHTML`) | **Run — each mutation was caught (3, 2 and 1 failures), then reverted** |
| FastAPI wiring (`backend/app/main.py`): routes, headers, static hosting | **Not run here** — `fastapi` was not installable in the build sandbox. `tests/test_api_fastapi.py` is written and skips itself until you `pip install -r requirements-dev.txt`. The file is a thin adapter (≈100 lines) and the logic behind each route *is* tested. Run that test file first on your machine. |
| Real calls to VirusTotal, Google Safe Browsing, Telegram, HaveIBeenPwned, Cloudflare | **Not run** (no outbound network in the sandbox). Response parsing is tested against mocked payloads shaped like the documented APIs; confirm with your own keys. |
| Visual design on a real phone, phone install, camera QR scanning, iOS Safari behaviour, Lighthouse/DevTools installability audit | **Not run** (layouts were checked only as headless-Chrome screenshots at phone and desktop widths) — needs a real phone/browser session. Part 3 tells you how. |

---

# Part 1 — System Overview

## 1.1 The big picture

```
                         YOUR PHONE
        ┌─────────────────────────────────────────────┐
        │   Telegram app            Mobile PWA        │
        │   (forward a message)     (home-screen app) │
        └───────┬───────────────────────┬─────────────┘
                │ message               │ HTTPS  (X-API-Token)
                ▼                       ▼
        ┌───────────────┐      ┌─────────────────────────────┐
        │ Telegram cloud│      │  YOUR VPS                   │
        └───────┬───────┘      │  ┌───────────────────────┐  │
   long-polling │              │  │ FastAPI  (main.py)    │  │
   or webhook   └─────────────▶│  │  /api/scan  /api/alerts│  │
                               │  │  /api/whoami           │  │
                               │  │  static PWA files      │  │
                               │  └──────────┬────────────┘  │
                               │             ▼               │
                               │  scanner · textscan · netsafe│
                               │  intel (optional VT / GSB)  │
                               │  alerts (SQLite)            │
                               └───────▲─────────────────────┘
                                       │ POST /api/alerts (X-Agent-Token)
                          ┌────────────┴───────────┐
                          │ VPS agent    Laptop agent │
                          └──────────────────────────┘

   Browser ──(only first 5 chars of a SHA-1 hash)──▶ api.pwnedpasswords.com   (never via your server)
```

## 1.2 The three jobs, step by step

**Job A — "I got a weird SMS."**

1. You long-press the message (WhatsApp/SMS) → *Forward* → pick your private bot in Telegram. (Or just paste it.)
2. Telegram delivers it to the bot (your Python process, either by *long polling* or a *webhook*).
3. The bot first checks that the **chat ID is on your allow-list** — strangers get silence, so nobody can use your bot as a free scanning service.
4. `textscan.scan_message()` finds every link — including **hidden** links behind words like "Click here" (Telegram stores these separately as `text_link` entities) — and judges the wording ("your account will be blocked today").
5. `scanner.scan_url()` judges each link (Part 2.3 explains how).
6. The bot replies, in seconds, with a verdict, the reasons, and the destination written **defanged** (`hxxp://paypa1-login[.]com`) so you cannot tap it by accident.

**Job B — "Check this link or QR before I open it."** The PWA sends the pasted text (or the text decoded from a QR code) to `POST /api/scan`, and renders the same verdict. Nothing is ever opened or clicked. The destination is displayed as inert text, not a hyperlink.

**Job C — "Is my password OK, and is my phone set up safely?"** The **Vault** screen estimates strength *on the phone*, and asks HaveIBeenPwned whether the password appears in known breaches using a privacy trick (Part 2.2). The **Health** screen is a switch-style checklist stored only on your device (it drives the posture score), plus a public-IP check. The **Alerts** screen shows events your VPS and laptop agents push to the server.

**The console (Home).** The first screen is a security-operations style overview: a posture ring (device checklist), tiles for links checked / threats caught / open alerts, a 7-day stacked bar chart of verdicts, a protection-modules list (heuristics, TLS probe, VirusTotal, Safe Browsing, Telegram — "configured" is read from server state, not assumed), and recommendations. Numbers come from the new `GET /api/overview`; without a token the hero says "Server not connected" and explains how to connect. On screens ≥900 px wide the bottom tab bar becomes a left navigation rail.

## 1.3 Where does your data go? (trust boundaries)

| Data | Leaves the phone? | Goes to | Notes |
|---|---|---|---|
| A password you type in the PWA | **Never** | — | Not stored, not logged, not sent |
| 5-hex-char SHA-1 prefix of that password | Yes | `api.pwnedpasswords.com` (directly) | Matches ~hundreds–thousands of hashes; see 2.2 |
| Text/link you scan in the PWA | Yes | **Your** server | Your server may query VirusTotal/Google if you add keys |
| A message forwarded to the bot | Yes | **Telegram's** servers, then your server | Forwarding takes it out of WhatsApp's end-to-end encryption. Forward only what you're comfortable with. |
| Device-health checklist ticks | No | Stays in `localStorage` | |
| "Recent checks" history | No | `localStorage` only; stores the **verdict + defanged domain**, never the message text | "Clear on-device data" in Settings wipes it (the token is kept) |
| Dashboard counters | Server → phone | Per-day **counts** of Safe/Suspicious/High verdicts, nothing else | `stats.py` never stores URLs, text or user identity |
| API token | No | Stored in `localStorage` on the phone | Protected by a strict CSP (Part 2.4) |
| Alerts | From your agents → your server → your phone | — | Last list is cached on the phone for offline viewing |

## 1.4 Repository map

```
mobile-security-companion/
├── MOBILE_PWA_BOOK_OF_WORK.md      ← this book
├── backend/app/
│   ├── scanner.py     URL heuristics + orchestration (the "brain")
│   ├── textscan.py    scam-wording rules + whole-message scanning
│   ├── netsafe.py     SSRF guard, short-link expansion, TLS probe
│   ├── intel.py       optional VirusTotal / Safe Browsing lookups
│   ├── rdap.py        optional domain-age lookup (RDAP)
│   ├── alerts.py      SQLite alert store (+ severity counts)
│   ├── stats.py       privacy-preserving per-day verdict counters
│   ├── service.py     framework-free handlers, auth, rate limiting, security headers
│   ├── telegram_bot.py   bot logic (+ long-polling runner)
│   └── main.py        thin FastAPI adapter + static hosting
├── pwa/               index.html · app.css (design tokens) · sw.js · manifest.json · icons/
│   └── js/            app · api · dom · ui · overview · posture · history · scan · password · health · alerts
├── agents/post_alert.py   how a VPS/laptop reports an alert
├── tests/             pytest (backend) · tests/js (Node) · tests/e2e (Playwright)
└── tools/make_icons.py    generates the PNG icons
```

**A design rule worth learning:** `service.py` contains *all* the request logic and knows nothing about FastAPI. `main.py` only translates HTTP into calls to `Service`. That is why 195 tests run in under a second with no web server, and why you could switch frameworks later without rewriting the security logic.

---

# Part 2 — Key Technical Decisions & Tradeoffs

## 2.1 Why a PWA instead of a native Android `.apk`?

A **Progressive Web App** is a website that can be installed, runs full-screen, works offline and can receive links shared from other apps. We chose it for speed of learning and iteration.

| | PWA (chosen) | Native Android app (`.apk`) |
|---|---|---|
| **Updating** | Upload files to the server. Next launch picks them up (the shell is revalidated every time; a "new version ready" banner appears). | Rebuild, sign, install or publish to a store |
| **iOS + Android** | One codebase | Two separate apps |
| **Build tooling** | None (HTML/CSS/JS) | Android Studio, Gradle, signing keys |
| **Distribution** | A URL | Play Store review, or **sideloading** (which is exactly the habit we tell users to avoid!) |
| **Attack surface** | Runs in the browser sandbox; no install-time permissions | You must request and justify powerful permissions |
| **Device access** | Limited (camera, share target, storage) | Broad |
| **Offline** | Via service worker cache | Native |

A security-teaching bonus: a security tool that asks people to *sideload an `.apk`* contradicts our own advice. A PWA avoids that contradiction.

### What native OS sandboxing forced us to do (why Telegram is in the design)

The most useful security feature for a phone would be "automatically scan every SMS and WhatsApp message I receive". Modern mobile operating systems deliberately forbid that, and a PWA is even more restricted:

* **iOS:** apps cannot read your SMS/iMessage inbox at all. WhatsApp's data is likewise sealed inside WhatsApp.
* **Android:** reading SMS needs special permissions that Google Play restricts to default messaging/dialer apps and a few approved exceptions. Reading other apps' notifications requires a powerful "notification access" permission that malware also loves, so it is rightly treated with suspicion.
* **Background execution:** both platforms aggressively freeze or kill background work to save battery. A website/PWA cannot reliably run a scanner in the background. Push notifications for web apps exist but are limited (on iOS only for apps added to the home screen).
* **Cross-app isolation:** one app cannot look inside another. That is the point of the sandbox — it also protects you from malicious apps.

**Telegram is the bridge that works *with* the sandbox instead of fighting it.** *You* choose what to forward (a deliberate, user-initiated act), Telegram is allowed to run in the background and notify you, it works identically on iOS and Android, and it needs no store approval. The cost is a privacy trade-off: forwarded text passes through Telegram's servers and your own VPS. That is why the bot is private (allow-listed chat IDs), replies in plain text with defanged links, and never logs message contents.

> **Lesson:** when the platform won't let you automate something, redesign so the *human* performs the one step the sandbox forbids — and make that step a single tap.

**Capabilities that differ by platform (check current docs; these change):**

* Secure context (HTTPS or `localhost`) is required for service workers, camera access and `crypto.subtle` (we need all three). A plain `http://192.168.x.x` address will *not* work. Part 4 shows two clean fixes.
* `BarcodeDetector` (in-page QR decoding) works in Chrome on Android but not in iOS Safari. The app detects this and shows a fallback: read the code with the phone's camera app, **copy** (don't open) the link, paste it into the scanner.
* "Share to app" (`share_target` in the manifest) works for installed PWAs on Android Chrome. On iOS use the Telegram route or paste.

## 2.2 Why k-anonymity (SHA-1 prefix) for breach checks?

**The problem.** You want to know "has this password appeared in a data breach?" The naïve way is to send the password to a website and ask. But then that website (and anyone watching your network, and any logs) learns your password. You would be *creating* the leak you wanted to detect.

**Step 1 — hashing.** A **hash function** turns any input into a fixed-size fingerprint. SHA-1 of `password` is:

```
5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
```

The service has a list of fingerprints of breached passwords. Sending the full fingerprint is better than the password, but it is still a stable identifier — an attacker who sees it can look it up in their own tables and recover weak passwords.

**Step 2 — k-anonymity.** Split the fingerprint:

```
prefix (sent)   suffix (kept on your phone)
5BAA6           1E4C9B93F3F0682250B6CF8331B7EE68FD8
```

The app requests `https://api.pwnedpasswords.com/range/5BAA6`. The server returns **every** suffix in its database that starts with `5BAA6` (typically several hundred to a few thousand lines like `1E4C9B…:12345`, where the number is how many times that password was seen). Your phone searches that list *locally* for its own suffix. The server only ever learns "someone is interested in one of these many hashes" — you are hidden in a crowd of size *k*. That property is called **k-anonymity**.

**Extra protections we added**

* `Add-Padding: true` — the server pads responses with fake rows (count `0`) so response *size* does not hint at the bucket. The app ignores count-`0` rows.
* `referrerPolicy: no-referrer`, `credentials: 'omit'`, `cache: 'no-store'` — no cookies, no referrer, no caching.
* The request goes **browser → HIBP directly**, never through your server. Your server never even sees the prefix. The service worker deliberately ignores cross-origin requests.
* The password is masked by default, never written to storage, and the meter updates with **zero network requests** (a test asserts this).
* If the breach service errors, the app says so — it never turns an error into a false "not found".

**Honest limitations**

* SHA-1 is broken for *security* purposes (signatures, password storage). Here it is only a **lookup key**, which is fine — the privacy comes from the prefix trick, not from SHA-1.
* A network observer sees one 5-character prefix: roughly one-in-a-million bucket, containing many candidates. Low risk, not zero.
* "Found in breaches" means the password exists in public breach data — not that *your* account was hacked. "Not found" does **not** mean strong: the local meter is a separate check.
* Our local strength estimator is a transparent teaching tool (character-set size × effective length, with penalties for common passwords, repeats, sequences and keyboard walks). It is **not** a replacement for a mature library such as `zxcvbn`, and it uses only a **small built-in word list (~400 words)** for its passphrase model: text built purely from those words (even with separators, a few digits or light leetspeak) is charged ~11 bits per word, so `correct horse battery staple` honestly scores "Fair" (≈50 bits) instead of "Strong". Words outside the list are not recognised, so rarer-word passphrases can still be over-credited. Use a password manager to *generate* passwords.
* Tip shown in the UI: test a *similar* password rather than one you use today.

## 2.3 Heuristic phishing detection vs paid threat-intelligence APIs

We use **both**, in layers, and fall back gracefully.

**Heuristics** = hand-written rules that score suspicious patterns. **Threat intel** = looking up a URL's reputation in a database maintained by others (VirusTotal, Google Safe Browsing).

| | Heuristics (always on) | Threat-intel APIs (optional) |
|---|---|---|
| **Speed** | Milliseconds, local | Network round-trip |
| **Privacy** | URL never leaves your server | URL is sent to a third party |
| **Cost / limits** | Free, unlimited | Keys required; free tiers are rate-limited and have usage terms — read them |
| **Brand-new phishing site** | **Catches it** if it *looks* fake (typosquat, odd TLD…) | **Often misses it** — nobody has reported it yet |
| **Convincing fake on a clean-looking domain** | Misses it | Catches it once it has been reported |
| **False positives** | Yes (examples below) | Fewer, but not zero |
| **Explainability** | Every point has a reason a human can read | Mostly a yes/no |
| **Works offline / no key** | Yes | No |

**Why layering wins:** heuristics are strong exactly where reputation databases are weak (fresh, unreported domains) and vice-versa. The scanner takes the *worst* signal: a Safe Browsing match or ≥3 VirusTotal engines forces a High-Risk verdict, and calm wording can never dilute a bad link.

### How the score works

Each check adds points; the sum (max 100) maps to a verdict. **Safe < 25 ≤ Suspicious < 60 ≤ High-Risk Phishing.**

| Signal | Points | Why |
|---|---|---|
| Domain registered < 7 / < 30 / < 90 days ago (online mode, RDAP) | 40 / 30 / 15 | Fresh domains are where phishing lives; unknown age adds **no** points, only a note |
| Typosquat / look-alike of a known brand (`paypa1`, `paypall`, `gooogle`) | 50 | Core phishing trick |
| `paypal.com.evil.tk` (brand only as a subdomain) | 45 | Reads as "paypal.com" at a glance |
| `@` trick, `paypal.com@evil.top` | 45 (35 if no dot before `@`) | The real host is *after* the `@` |
| Direct `.apk`/`.exe` download | 45 | Android banking-malware favourite |
| Obfuscated IP such as `http://2130706433/` | 45 | Hides an IP address |
| Mixed alphabets (Cyrillic `а` + Latin) | +25 on top of IDN 20 | Homograph attack |
| Raw IP address host | 35 | Real brands use names |
| Invalid SSL certificate (online check) | 35 | Browser would warn |
| Brand name on an unrelated domain | 35 (20 for the common word "apple") | `sbi-kyc-update.top` |
| Suspicious TLD (`.top`, `.xyz`, `.tk`…) | 20 | Heavily abused, cheap |
| Plain `http://` | 15 | Not encrypted |
| Short link, odd port, many hyphens/subdomains, login-type words | 5–10 each | Weak hints that add up |

Notice that a single weak hint (an odd TLD alone = 20) is *below* the Suspicious line. Rules are designed so that **one signal warns, several signals convict.**

### Techniques worth understanding

* **Skeleton comparison.** `paypa1`, `раураl` (Cyrillic letters) and `paypal` all reduce to the same "skeleton" after mapping look-alike characters (`1→l`, `0→o`, `rn→m`, Cyrillic `а→a`…). Equality with a brand name when the text is *not* the real brand = typosquat.
* **Edit distance.** Names one letter away from a brand (≥6 letters) are flagged: `paypall`, `gooogle`.
* **Redirect unwrapping.** Links in Gmail, Facebook, YouTube, LinkedIn and Outlook SafeLinks are wrapped (`google.com/url?q=…`). A trusted outer domain says nothing about the destination, so we extract and judge the *inner* URL. Unwrapping only fires for **genuine** domains — `google.com.evil.tk/url?q=` is *not* unwrapped (there is a test).
* **Registered-domain logic.** `accounts.google.com` is fine because its registered domain is `google.com`; `google.com.evil.tk` is not because its registered domain is `evil.tk`. A small multi-part-suffix list handles `.co.in`, `.co.uk`, etc.
* **Defanging.** Output URLs are shown as `hxxp://…[.]…` so a tired thumb cannot tap them.

### False positives and false negatives (know the limits)

* **False positive — now handled by an allow-list:** `paypay.com` is a real payments brand one letter from "paypal". Known-good look-alikes (`KNOWN_LOOKALIKES` in `scanner.py`, extendable with `SAFE_DOMAINS=a.com,b.com`) are matched on the **registered domain only**, so `paypay.com.evil.tk` earns no trust, and an unlisted near-miss like `paypall.com` is still flagged. The list is the escape hatch; the heuristic stays strict.
* **Handled on purpose:** `apple-pie-recipes.com` stays *Safe* (the word "apple" is ordinary English, so its brand weight is reduced); a legitimate internationalised domain like `münchen.de` is *noted* but not condemned; `sbi.co.in`, `onlinesbi.sbi`, `amazon.in`, `accounts.google.co.in` are recognised as genuine.
* **False negatives:** a phishing page on a freshly registered, innocent-looking domain (`secure-bank-help.com` with a clean certificate) can still score low if it is *old enough*. The scanner now adds **domain age** (RDAP via `rdap.org`; only the registered domain is sent; set `DOMAIN_AGE=0` to disable), which catches brand-new campaigns. Still missing: certificate-transparency age and page-content analysis in a sandbox. If the RDAP lookup fails the result is "age unknown" with a note, never a penalty.
* **Wording coverage:** besides English, the text scanner now knows Hinglish threats ("account band ho jayega"), fake e-challan/traffic-fine demands, too-good-to-be-true job offers, remote-control-app requests (AnyDesk/TeamViewer) and guaranteed-returns bait. Other languages are still uncovered. The brand list now also includes Indian government services (Parivahan, DigiLocker, EPFO), food/shopping apps, and common global targets (Coinbase, Binance, DocuSign, USPS…).
* **"Safe" never means guaranteed.** The UI and bot say so explicitly.

## 2.4 Other decisions worth learning from

| Decision | Reason |
|---|---|
| **SSRF guard** (`netsafe.is_public_host`) | The server fetches URLs that *strangers* control. Without a guard, a link to `http://169.254.169.254/` (cloud metadata) or `http://localhost:…` makes *your server* attack *itself*. We resolve the name and require **every** address to be globally routable, fail closed on errors, and re-check at **every redirect hop**. Residual risk: DNS re-resolution between check and fetch (DNS rebinding) — run the server with outbound firewall rules as defence in depth. |
| **Only expand known shorteners** | Fetching an arbitrary suspicious URL from your server tells the attacker "this link was opened by a security tool at IP x". We follow only well-known shortener domains. |
| **TLS probe runs on the server, not the phone** | Your phone's IP never touches the suspicious host. |
| **Secure-by-default API** | If `API_TOKEN` isn't set, `/api/*` answers 503 unless you explicitly set `DEV_MODE=1`. Tokens are compared in constant time. |
| **Separate tokens** | `API_TOKEN` (phone) and `AGENT_TOKEN` (agents) differ, so a stolen phone token cannot forge alerts. |
| **Rate limiting** | Per-IP and per-Telegram-chat limits stop scan abuse. |
| **Strict CSP + no `innerHTML`** | No inline scripts are allowed, and every piece of network-supplied text (alert titles, URLs) is inserted with `textContent`. The browser test injects `<img onerror>` payloads to prove it. |
| **Service-worker rules** | Cache the app's own files and the last alerts list only. Never cache `POST /api/scan`, `/api/whoami`, or any cross-origin request. |
| **No content logging** | Logs record the verdict and counts, never message text. Exception text from Telegram/VirusTotal calls is reduced to its type so tokens in URLs can't leak into logs. |
| **Plain-text bot replies** | No `parse_mode` ⇒ no markup injection from attacker-controlled text. |
| **Stdlib-only scanner** | Fewer dependencies = smaller supply-chain attack surface. |

**What this app does *not* do:** it cannot see inside other apps, block anything automatically, detect malware already on the phone, or perform a true DNS-leak test (that needs a special DNS server that observes which resolver you use — the app links to dedicated testers instead).

## 2.5 Why the console looks the way it does

Enterprise security products (consumer VPN apps, email-security consoles, endpoint suites) share a pattern: **one status answer first, evidence second, actions third.** Aegis follows it:

* **Status first** — the hero states *Action needed / Needs attention / No active threats* and links to the single next step. It is derived from real inputs (unreviewed high-severity alerts, then device-checklist score), not decoration.
* **Evidence** — tiles and a 7-day chart come from server counters; the verdict card shows a risk gauge, the **link journey** (every hop, e.g. Google redirector → fake PayPal) and one bar per scoring factor so you can see *why*.
* **Honest empties** — no token, offline, or no data each get an explicit state instead of fake numbers.
* **Constraints kept** — strict CSP (no inline styles/scripts; styling via CSSOM), no `innerHTML`, dark mobile-first layout, 44 px+ tap targets.

Tradeoff: the dashboard needs one more endpoint (`/api/overview`) and a counters table. We kept it privacy-preserving by storing counts only. Limit: this is a personal-scale console — no multi-user roles, SSO or audit exports as in real enterprise products.

![Home on a phone](docs/home-mobile.png){width=40%} ![Link verdict on a phone](docs/scan-mobile.png){width=40%}

![Home on desktop (left rail)](docs/home-desktop.png){width=90%}

## 2.6 Decision log: alternatives considered, trade-offs, and blockers we hit

This is the "why not the other way?" table. Read it as a record of engineering judgement: every row names what we chose, what else was possible, and what it cost us.

### Decisions

| # | Question | Chosen | Alternatives | Why chosen | What we gave up |
|---|---|---|---|---|---|
| 1 | App type | **PWA** | Native Android `.apk`; Flutter/React Native | Update by uploading files; one codebase for Android and iOS; no store review; no risky install-time permissions | Background work, SMS/notification access, deep device integration |
| 2 | Front-end stack | **Vanilla JS + CSS, no build step** | React/Vue with a bundler | Strict CSP is easy to keep; tiny attack surface and no npm supply chain; every file is readable by a learner | Less ergonomic for very large UIs; hand-written DOM helpers |
| 3 | How to reach SMS/WhatsApp content | **User forwards to a Telegram bot** | Android app reading SMS; notification-listener service; WhatsApp Business API | Works with the OS sandbox rather than against it; identical on iOS and Android; no store approval | One manual step per message; forwarded text passes through Telegram's servers (outside WhatsApp end-to-end encryption) |
| 4 | Backend framework | **FastAPI as a thin adapter over a framework-free `Service` class** | Logic written directly in route handlers; Flask | Security logic is testable without a web server (hundreds of tests run in seconds); framework can be swapped | One extra layer of indirection; the adapter itself needs its own test (not run in the build sandbox) |
| 5 | Breach check | **k-anonymity: send 5 hex chars of the SHA-1, match locally** | Send the full password; send the full hash; download the whole breach dataset | Server never learns the password or the full hash; no huge download; no account needed | Residual leak of one 5-char prefix; depends on a third-party service being up |
| 6 | Where the breach request goes | **Browser straight to HIBP** | Proxy through our server | Our server never even sees the prefix | Cannot rate-limit or cache it centrally |
| 7 | Phishing detection | **Layered: local heuristics first, optional VirusTotal/Safe Browsing, optional domain-age** | Heuristics only; paid threat-intel only | Heuristics catch fresh unreported domains and work offline; intel catches convincing fakes once reported; worst signal wins | False positives and false negatives in heuristics; privacy cost when URLs go to third parties; API keys and limits |
| 8 | Scoring | **Additive points with explainable reasons, thresholds 25 / 60** | Machine-learning classifier; single yes/no rule | Every verdict can be explained to a human in one line each; no training data needed; easy to unit-test | Hand-tuned weights; cannot learn new patterns by itself |
| 9 | Following links | **Expand only known shorteners; TLS probe from the server; SSRF guard on every hop** | Fetch every suspicious URL; fetch nothing | Lets us unmask `bit.ly` without telling attackers a security tool opened their link or letting strangers aim our server at internal addresses | Unknown redirectors are not followed; DNS-rebinding risk remains (firewall advised) |
| 10 | Domain registry logic | **Small built-in multi-part-suffix list** | Full Public Suffix List library | Stdlib-only scanner means fewer dependencies | Rare suffixes may be mis-split; refresh the list periodically |
| 11 | Domain age | **RDAP via rdap.org, fail-open** | WHOIS scraping; paid domain-age feeds; skip it | RDAP is the structured modern successor to WHOIS and needs no key | Extra network call; unknown age adds a note, not points |
| 12 | Look-alike false positives | **Allow-list on registered domain** | Lower the typosquat weight; ignore edit-distance rule | Keeps the rule strict while giving an escape hatch; cannot be abused through subdomains | A list somebody has to maintain |
| 13 | Auth | **Static tokens: `API_TOKEN` for the phone, separate `AGENT_TOKEN` for agents; constant-time compare** | OAuth/OIDC; user accounts; no auth | Right-sized for one person; a stolen phone token cannot forge alerts | No multi-user roles, no SSO, no token rotation UI |
| 14 | Token storage on the phone | **`localStorage` behind a strict CSP and no `innerHTML`** | Cookies; in-memory only | Simple, works offline; XSS is the real threat and is closed off | Anything with script execution on the origin could read it; browsers may clear it |
| 15 | Dashboard numbers | **Server-side per-day counts only** | Log every URL and message; client-only counters | Gives real totals across devices without ever storing content | No per-URL forensics later |
| 16 | Offline behaviour | **Cache the app shell and the last alerts; never cache scans** | Cache everything; no offline mode | Works on a train; a cached scan could display a stale "Safe" | Offline scan says "treat as UNVERIFIED" instead of answering |
| 17 | Password strength | **Own transparent estimator plus a small dictionary-word model** | `zxcvbn`; length-only rule | Explainable, no dependency, works under strict CSP; `zxcvbn` could not be installed in the build sandbox | Less accurate than `zxcvbn`; small word list |
| 18 | Telegram delivery | **Long polling by default, webhook optional** | Webhook only | Polling needs no public HTTPS endpoint, easy for beginners | Slightly higher latency and an always-running process |
| 19 | Alert storage | **SQLite, 500-row cap** | Postgres; flat files | Zero setup, one file | Single-writer; fine for one user, not for a fleet |
| 20 | Alert notifications | **Telegram push for high/critical only** | Push everything; web push | Low noise, works when the PWA is closed | Needs the bot configured; web push is not built |
| 21 | UI direction | **Dark enterprise console: status first, evidence second, actions third** | Plain tabbed utility UI (our first version) | Matches how security products communicate; one glance gives the answer | A more complex UI and one extra endpoint |

### Blockers we hit and how each was resolved

| Blocker | Impact | Resolution |
|---|---|---|
| **Phone OSes forbid reading other apps' messages and background scanning** | The "scan every incoming SMS" idea is impossible for a PWA (and heavily restricted for native apps) | Redesigned around a deliberate single step: forward to a Telegram bot (Decision 3) |
| **Service workers, camera and `crypto.subtle` need HTTPS** | `http://192.168.x.x` fails on a phone | Documented two clean routes: Caddy with a real domain, or Tailscale; plus `localhost` port-forwarding for testing |
| **`BarcodeDetector` is missing in iOS Safari** | In-page QR scanning cannot work on iPhones | Feature detection plus a manual fallback (use the camera app, copy the link, paste) |
| **The build sandbox had no outbound network and no `pip`** | `fastapi` could not be installed, so `main.py` was never run; real VirusTotal/Telegram/HIBP/RDAP calls were impossible | Put all logic in a framework-free `Service` tested directly; mocked every external API; marked the unverified areas honestly in the book |
| **Strict CSP blocked the test tool's `wait_for_function` (it uses `eval`)** | Browser tests hung or failed | Polled with `page.evaluate` instead of weakening the CSP |
| **Gmail-wrapped links hide the real destination** | A naive check trusts `google.com` | Unwrap redirectors only on genuine domains, then judge the inner URL |
| **Defanging replaced only the first `http`** | A wrapped link's inner `http://` stayed tappable in the bot reply | Replace all occurrences; a test asserts no tappable URL remains |
| **Malformed URLs (e.g. `https://[::1`) crashed the scanner** | A hostile string could crash a scan | Safe parsing wrappers; scanning never raises |
| **Typosquat-only domains scored "Suspicious" instead of "High"** | A clear phishing signal under-reported | Raised the typosquat weight to 50 and made the tests state expected verdicts explicitly |
| **Cache name changed after a `sw.js` version bump** | Offline test looked in the old cache | Test updated to the new cache name; the lesson is to bump `VERSION` whenever the file list changes |
| **`paypay.com` flagged as a fake of PayPal** | A real service reported as phishing | Look-alike allow-list on registered domain (Decision 12) |
| **A passphrase of dictionary words scored "Strong"** | Over-credited weak-ish passwords | Added a word-model cap; honest ~50 bits for four common words |

---

# Part 3 — Testing & Verification

## 3.1 Test map

| Command | What it runs | Count |
|---|---|---|
| `pytest tests --ignore=tests/e2e` | Backend + Node unit tests | 195 (+1 skipped FastAPI wiring test until installed) |
| `pytest tests/e2e` | Headless Chrome tests of the PWA | 23 |
| `pytest` | Everything | 218 passed, 1 skipped (as built) |

| File | Proves |
|---|---|
| `test_scanner.py` | Heuristics, unwrapping, the headline example, safe-site allow cases, SSRF/TLS/intel behaviour with injected fakes |
| `test_netsafe.py` | Private/loopback/metadata blocking, redirect-chain vetting, a **real local TLS server with a self-signed cert**, `fetch_once` refusing to follow redirects |
| `test_intel.py` | VirusTotal ID encoding, headers, response parsing, errors without leaking keys |
| `test_textscan.py` | Link extraction, "do **not** share OTP" not flagged but "share your OTP" flagged |
| `test_service.py` | Auth, 401/503, rate limits, validation, alert store, SQL-injection inertness, pruning, CSP content |
| `test_improvements.py` | Look-alike allow-list (and why subdomains get no trust), new brands vs real sites, Hinglish/e-challan/job/remote-access wording, RDAP parsing + URL-injection refusal, graduated domain-age scoring, Telegram alert push (plain text, clipped, outage-proof) |
| `test_stats_overview.py` | Counters store only counts; `/api/overview` shape, auth, and integration flags |
| `test_telegram.py` | Verdict replies, defanging, hidden links, stranger silence, rate limit, webhook secret |
| `tests/js/password.test.mjs` (via `test_password_js.py`) | Strength estimator + **k-anonymity against a mocked HIBP** |
| `e2e/test_pwa.py` | Rendering, installability, offline, XSS, password privacy, dashboard numbers, on-device history privacy, desktop rail |
| `test_api_fastapi.py` | FastAPI routes/headers/static hosting (**run it on your machine**) |

## 3.2 Walkthrough: the Gmail-wrapped phishing URL

The test URL:

```
https://www.google.com/url?q=http://paypa1-login.com&source=gmail&ust=1795156542138000&sa=E
```

**Anatomy.** This is not a Google page; it is Google's *link wrapper* that Gmail puts around links. The only parameter that matters is `q` — the destination. `source=gmail` says where it came from. `ust` looks like an expiry timestamp (1795156542 seconds → 2026-11-20 06:35 UTC). A naive checker sees `google.com`, a trusted name, and says "safe". That is precisely the trap.

**What the scanner does** (`pytest tests/test_scanner.py::test_google_redirect_wrapping_typosquat_is_high_risk`):

1. `unwrap_once()` confirms the host is a *genuine* Google domain and extracts `q` → `http://paypa1-login.com`.
2. `analyze_static()` examines the real destination.
3. The brand check turns the label `paypa1` into the skeleton `paypal` → typosquat.

Actual scanner output (offline mode):

| Signal | Points |
|---|---|
| `typosquat` — "'paypa1' imitates 'paypal'" | 50 |
| `http` — not encrypted | 15 |
| `keywords` — "login" | 10 |
| `unwrapped` — "Wrapped in a www.google.com redirect" (informational) | 0 |
| **Total** | **75 → High-Risk Phishing** (≥ 60) |

`final_url` is `http://paypa1-login.com`, and `chain[0]` still holds what you pasted, so you can see the whole journey.

**The bot's reply to a forwarded message** containing that link (generated by `build_reply`):

```
🔴 HIGH-RISK PHISHING  (risk score 75/100)

Link: hxxp://paypa1-login[.]com
(started as hxxps://www[.]google[.]com/url?q=hxxp://paypa1-login[.]com&source=gmail&ust=1795)

Why:
- Looks like a fake of 'paypal' ('paypa1' imitates 'paypal')
- Not encrypted (plain http, not https) — anything typed could be read in transit
- Sensitive words in the link: login

DO NOT open it. Never enter passwords, card details or OTPs. Delete the message (...)
Checked with: offline heuristics
```

A test asserts that **no tappable URL** remains in the reply. (While writing the tests this caught a real bug: the first version defanged only the first `http`, leaving the inner `http://` of a wrapped link live.)

**Try it yourself** in the browser tests: `test_scan_example_url_shows_high_risk_and_defanged_destination` pastes this URL into the real UI and checks the card, the defanged text, and that the result contains zero `<a>` links.

## 3.3 Walkthrough: mocking the breach API (k-anonymity)

We never call the real HaveIBeenPwned service in tests. We replace it with a fake that returns a realistic response (random decoy rows plus, sometimes, the test password's own suffix). Then we assert what **left** the phone.

*Node level* (`tests/js/password.test.mjs`) — `hibpCheck()` receives a fake `fetch`:

```js
const f = mockFetch({ body: `...decoys...\n${suffix}:12345\n...` });
assert.equal(await hibpCheck(secret, f), 12345);
assert.equal(f.calls[0].url, `https://api.pwnedpasswords.com/range/${prefix}`);   // exactly 5 hex chars
assert.ok(!JSON.stringify(f.calls).includes(secret));                              // password never sent
assert.ok(!JSON.stringify(f.calls).toUpperCase().includes(suffix));                // suffix never sent
```

It also tests: padded `count 0` rows are ignored, a fallback when the `Add-Padding` CORS preflight fails, and that an HTTP 503 becomes an *error*, not "not found".

*Browser level* (`test_password_check_sends_only_a_5_char_hash_prefix`) — Playwright intercepts `api.pwnedpasswords.com`, and a recorder captures **every** request the page makes (URLs, headers, bodies). The test then asserts:

* exactly one breach-API call, matching `/range/[0-9A-F]{5}`;
* the password, its hash suffix and its full hash appear in **no** request anywhere;
* `Add-Padding: true` was sent and no `Referer` header;
* `localStorage`, `sessionStorage` and cookies contain no trace of the password;
* the input is masked by default; and typing a password (before pressing "Check") makes **zero** network requests.

**Proof the tests can fail.** We temporarily changed the code to request `/range/<full hash>`; both the Node and the browser tests failed immediately; then we restored it. Tests that cannot fail prove nothing.

## 3.4 Walkthrough: PWA offline and installability checks

Run `pytest tests/e2e`. Highlights:

* **Manifest & icons** — name, `display: standalone`, theme colour, 192/512 icons and a **maskable** icon; each icon is downloaded and its real pixel size read from the PNG header and compared to the manifest.
* **Service worker** — waits until it controls the page, then verifies the precache holds the shell (`/`, `/app.css`, `/js/*.js`, icons, manifest). The cache is named `msc-shell-v2`; the test would have caught a forgotten rename after a `VERSION` bump — it did, once, during the redesign.
* **Offline shell** — the browser is switched offline and the page **reloaded**: the app still renders, the offline banner appears, and a scan attempt says *"Can't reach the scanner… Treat the link as UNVERIFIED"* (fail-safe, not fail-open). The password meter keeps working offline.
* **Offline alerts** — alerts load online once, the browser goes offline, the page reloads, and the last alerts show with *"Offline copy — may be out of date."*
* **XSS** — alert text such as `<img src=x onerror=…>` is displayed literally; the test confirms no handler ran and no `<img>`/`<script>` element was created.
* **Strict CSP** — the test server sends the *same* CSP header as production, so any inline-script regression shows up as a console error and fails `test_renders_mobile_first_dark_ui_without_errors`. (Fun fact: this CSP even blocked Playwright's own `wait_for_function`, which uses `eval` — we polled instead of weakening the policy.)

**Lighthouse / DevTools audit (do this on your machine).** Lighthouse was not run during the build. Recent Lighthouse versions removed the dedicated "PWA" score, so use both of these:

1. Chrome DevTools → **Application** tab → *Manifest* (shows errors and the **Installability** checklist) and *Service Workers* (tick **Offline**, reload).
2. `npx lighthouse https://YOUR-DOMAIN --view` and review *Performance, Accessibility, Best Practices, SEO*.

Also confirm on a real phone that Chrome offers **Install app**, and that the app opens full-screen.

---

# Part 4 — Setup & Mobile Install Guide

## 4.1 Prerequisites

Python 3.10+ (the project was built on 3.13), a terminal, and for tests Node 22+ and Chrome. Optional: a VPS (any small Linux VM), a domain name, a Telegram account.

## 4.2 Run it on your computer (5 minutes)

```bash
cd mobile-security-companion
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
playwright install chromium          # or: export CHROME_PATH=/usr/bin/google-chrome

pytest                                # all green? (the FastAPI test now runs too)

cd backend
DEV_MODE=1 SCAN_ONLINE=0 uvicorn app.main:app --reload --port 8000
# open http://localhost:8000   (localhost counts as a secure context)
# interactive API docs (DEV_MODE only): http://localhost:8000/api/docs
```

`DEV_MODE=1` lets the API work without a token and enables the docs. **Never use it on a public server.** `SCAN_ONLINE=0` means "never touch the network — pure heuristics".

**The app does not read `.env` by itself.** Load it into the environment first: `set -a; source .env; set +a`, or use systemd's `EnvironmentFile=` (below).

## 4.3 Configure secrets

```bash
cp .env.example .env
python3 -c "import secrets;print(secrets.token_urlsafe(32))"   # run twice: API_TOKEN and AGENT_TOKEN
```

Never commit `.env` (add it to `.gitignore`). Treat the Telegram bot token, VirusTotal and Safe Browsing keys like passwords.

## 4.4 Create the Telegram bot

1. In Telegram, message **@BotFather** → `/newbot` → choose a name → copy the token into `TELEGRAM_BOT_TOKEN`.
2. Start the bot (from `backend/`, with the environment loaded): `python -m app.telegram_bot`
3. Open a chat with your new bot and send `/start`. Because your chat isn't allow-listed yet, it replies with **your chat ID**. Put it in `TELEGRAM_ALLOWED_CHAT_IDS`, restart the bot.
4. Forward it a suspicious message — you should get a verdict.

*Webhook alternative* (instead of polling; needs HTTPS on your VPS): set `TELEGRAM_WEBHOOK_SECRET`, then register once:
`curl -s "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/setWebhook" -d "url=https://YOUR-DOMAIN/telegram/webhook" -d "secret_token=$TELEGRAM_WEBHOOK_SECRET"`.
Do not run polling and a webhook together.

## 4.5 Host on a VPS (HTTPS is mandatory for phone install)

Service workers, camera and `crypto.subtle` need a **secure context**. On a phone, `http://192.168.1.20:8000` is *not* secure — install and the password checker will fail. Use HTTPS:

**Option A — public domain with Caddy (automatic certificates).** Point a DNS `A` record at your VPS, open ports 80/443 only, and install Caddy:

```
sec.example.com {
    encode gzip
    reverse_proxy 127.0.0.1:8000
}
```

**Option B — private, no public exposure.** Install Tailscale on the VPS and phone, then `tailscale serve` to publish the app over HTTPS inside your private network (certificate handled for you).

Run the API as a service (`/etc/systemd/system/msc-api.service`):

```ini
[Service]
User=msc
WorkingDirectory=/opt/msc/backend
EnvironmentFile=/opt/msc/.env
ExecStart=/opt/msc/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
Restart=always
NoNewPrivileges=true
```

A second unit for the bot uses `ExecStart=/opt/msc/.venv/bin/python -m app.telegram_bot`. Set `TRUST_PROXY=1` **only** when uvicorn listens on `127.0.0.1` behind Caddy, so the "public IP" check reports your phone's real address and nobody can spoof it with a forged header.

Hardening checklist: firewall everything except 80/443 (and SSH from your own IP or via keys only); keep the OS updated; run as a non-root user; consider blocking the VPS's outbound access to private ranges as a second SSRF layer.

## 4.6 Connect your VPS and laptop agents (alert feed)

```bash
export AGENT_TOKEN='the-agent-token'
python3 agents/post_alert.py --url https://sec.example.com --source vps \
    --severity high --title "SSH brute force" --detail "52 failed logins from 203.0.113.50"
```

The script reads the token from the environment (not the command line, where `ps` would reveal it). `agents/post_alert.py` contains a ready-made cron example. The alert appears on the phone under **Alerts**, and a red badge counts unseen high/critical alerts.

## 4.7 Install on your phone ("Add to Home Screen")

First visit your HTTPS address in the phone's browser, open **⚙ Settings**, paste your `API_TOKEN` and **Save**.

**Android (Chrome):** menu **⋮** → **Install app** (or **Add to Home screen**) → confirm. The icon appears on your launcher and the app opens full-screen. (Samsung Internet: menu → *Add page to* → *Home screen*.) Bonus: with the app installed, Android's **Share** sheet lists *Aegis* — share any link from any app and it is scanned automatically.

**iPhone/iPad (Safari):** tap **Share** (square with arrow) → **Add to Home Screen** → **Add**. Open it from the home screen (not from Safari) so it runs as an app. On iOS, use Telegram for forwarding messages; in-page QR decoding isn't available, so the app shows the manual fallback.

**Update flow (the whole point of a PWA):** upload new files → open the app → a **"A new version is ready — Reload"** banner appears → tap it. If you change the list of files in `pwa/sw.js`, bump `VERSION` there so old caches are cleared.

## 4.8 Test on a real phone *before* you have a domain

With Android and USB debugging: open `chrome://inspect/#devices` on your computer, enable **port forwarding** `8000 → localhost:8000`, and browse to `http://localhost:8000` **on the phone**. To Chrome that is `localhost`, so it's a secure context and the service worker, camera and hash features all work.

## 4.9 Troubleshooting

| Symptom | Likely cause → fix |
|---|---|
| No "Install app" option | Not HTTPS, or the manifest/service worker has errors → DevTools → Application → Manifest |
| "Secure context required" when checking a password | You opened it over plain `http://IP` → use HTTPS/`localhost` |
| "The server rejected the API token" | Token in ⚙ Settings ≠ `API_TOKEN` on the server |
| "Server has no API_TOKEN configured" | Set `API_TOKEN` (or `DEV_MODE=1` locally only) |
| Scan says "Too many scans" | Rate limit (`RATE_PER_MIN`, default 30/min) |
| Bot is silent | Your chat ID isn't in `TELEGRAM_ALLOWED_CHAT_IDS` (send `/start`), or polling isn't running, or a webhook is registered |
| Camera button shows the "can't read QR in-page" note | Browser lacks `BarcodeDetector` (e.g. iOS) → use the phone camera app, copy (don't open) the link, paste |
| UI shows old version | Open once more and tap **Reload**; or bump `VERSION` in `sw.js` |
| Cloudflare line says "could not reach" | Offline, or your network/browser blocked that cross-origin request — the server-side IP still shows |
| Safari "forgets" settings | Browsers can clear site data for sites you don't use; installed home-screen apps are treated more kindly. Re-enter the token |

---

# Part 5 — Appendix

## 5.1 Glossary

* **AppSec** — securing the software you write. **DevSecOps** — building security checks into the development and deployment workflow.
* **PWA** — a website with a *manifest* (name, icons, colours) and a *service worker* so it installs and works offline.
* **Service worker** — a script that sits between the page and the network and can answer from a cache.
* **Secure context** — HTTPS (or `localhost`); required for powerful browser features.
* **CSP (Content-Security-Policy)** — a response header telling the browser exactly which scripts/styles/connections are allowed; the best defence against injected script (XSS).
* **XSS** — attacker-supplied text becoming running code in your page. Prevented here by `textContent` + CSP.
* **SSRF** — tricking *your server* into requesting an internal address.
* **Typosquatting** — registering a near-miss of a real name. **Homograph attack** — using look-alike characters from other alphabets.
* **Punycode (`xn--…`)** — how non-ASCII domain names are written in ASCII.
* **IDN** — internationalised domain name.
* **Defang** — rewriting a URL (`hxxp`, `[.]`) so it can't be clicked.
* **Hash / SHA-1** — a one-way fingerprint function. **k-anonymity** — hiding one record among at least *k* similar ones.
* **VirusTotal / Google Safe Browsing** — services that aggregate URL/file reputation.
* **Webhook vs long polling** — the server is *called* by Telegram vs the bot *asks* Telegram repeatedly.
* **Mutation testing (informal)** — deliberately breaking code to confirm a test fails.
* **Constant-time comparison** — comparing secrets without timing differences that leak information (`hmac.compare_digest`).

## 5.2 Ideas for next steps

1. Add certificate-transparency age and sandboxed page-content analysis to the scorer. *(Domain age and the look-alike allow-list are done.)*
2. Move `KNOWN_LOOKALIKES` into a data file you can update without redeploying.
3. Add more brands and local-language scam phrases; write a test for each new rule *first*.
4. Web Push (notifications when the PWA is closed) — Telegram push for high/critical alerts is done (`PUSH_ALERTS=0` disables it).
5. Run `pip-audit` and `npm audit`-style checks in CI; pin dependency versions.
6. Replace the strength estimator with `zxcvbn` (vendored locally, loaded from `'self'`, so the CSP stays strict). It could not be installed in the build sandbox (no network), so a small word-list model was added instead.
7. Add a "report this scam" button that copies the 1930 / cybercrime.gov.in details (India).

## 5.3 One-page cheat sheet

```bash
pytest                               # everything
pytest tests --ignore=tests/e2e      # fast unit tests
pytest tests/e2e                     # browser tests
cd backend && DEV_MODE=1 uvicorn app.main:app --reload       # local server
cd backend && python -m app.telegram_bot                     # run the bot (polling)
python tools/make_icons.py                                   # regenerate icons
```

**Exporting this book to PDF:** `pandoc MOBILE_PWA_BOOK_OF_WORK.md -o book.pdf --toc --pdf-engine=xelatex` (the ASCII diagrams and tables are plain text, so they survive export), or open the file in VS Code and use a "Markdown PDF" extension, or print from a Markdown previewer.
