"""Scene list for the Aegis explainer video: slide HTML body + narration text."""
import os as _os
DOCS = "file:///" + _os.path.abspath(_os.path.join(_os.path.dirname(__file__), "..", "..", "docs")).replace("\\", "/") + "/"

def code(s):
    import html
    return f'<pre class="code">{html.escape(s.strip(chr(10)))}</pre>'

SNIP0 = code(r'''
def skeleton(s: str) -> str:
    """Collapse look-alike characters so 'paypa1', 'раураl' and 'paypal' compare equal."""
    s = unicodedata.normalize("NFKC", s.lower()).translate(_CONFUSABLES)
    return s.replace("rn", "m").replace("vv", "w")

def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transposition)."""
    ...

def _verdict(score: int) -> str:
    if score >= HIGH_AT:        # 60
        return VERDICT_HIGH
    if score >= SUSPICIOUS_AT:  # 25
        return VERDICT_SUSPICIOUS
    return VERDICT_SAFE
''')
SNIP1 = code(r'''
const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
...
const prefix = hash.slice(0, 5), suffix = hash.slice(5);   // ONLY `prefix` leaves the device
const opts = { referrerPolicy: 'no-referrer', credentials: 'omit', cache: 'no-store' };
// Add-Padding makes every response a similar size so a network observer can't guess the bucket.
res = await fetchFn(RANGE_URL + prefix, { ...opts, headers: { 'Add-Padding': 'true' } });
''')
SNIP2 = code(r'''
def is_public_host(host, resolver=_default_resolver) -> bool:
    """True only if *every* address the host resolves to is a public, global IP.
    Blocks loopback, RFC1918, link-local (cloud metadata 169.254.169.254) ...
    Unresolvable hosts are treated as not public (fail closed)."""
''')

SCENES = [
    dict(
        tag="Explainer",
        html="""
<div class="center">
  <div class="logo">&#x1F6E1;</div>
  <h1 class="big">Aegis Mobile Security Companion</h1>
  <p class="sub">A PWA, a FastAPI scanner and a Telegram bot for personal phone safety</p>
  <p class="chips"><span>Project</span><span>Code</span><span>Features</span><span>Drawbacks</span></p>
</div>""",
        say="""Welcome. In this video we will walk through Aegis, a mobile security companion. It is a personal phone safety project made of three parts: an installable web app, a Python scanner A P I, and a Telegram bot. We will look at what it does, how the code is built, its main features, and, just as importantly, its drawbacks and limits.""",
    ),
    dict(
        tag="The problem",
        html="""
<h2>The problem</h2>
<ul class="big-list">
  <li><b>Scam SMS &amp; WhatsApp messages</b> &mdash; "your account will be blocked today, click here"</li>
  <li><b>Phishing links &amp; QR codes</b> &mdash; look-alike domains such as <code>paypa1-login.top</code></li>
  <li><b>Leaked passwords</b> &mdash; reused across sites, already in breach dumps</li>
  <li><b>The catch:</b> iOS and Android <i>forbid</i> apps from reading your SMS or other apps' messages</li>
</ul>""",
        say="""Here is the problem. Every day people receive scam messages saying their bank account will be blocked, or that a parcel is waiting, with a link that leads to a fake login page. Phishing links hide behind look alike domain names and QR codes. Passwords get reused and leak in data breaches. The ideal tool would scan every message automatically, but modern phone operating systems deliberately forbid apps from reading your SMS inbox or looking inside WhatsApp. So Aegis had to be designed to work with that sandbox, not against it.""",
    ),
    dict(
        tag="Architecture",
        html="""
<h2>Architecture: three cooperating pieces</h2>
<div class="arch">
  <div class="box"><div class="bt">Mobile PWA</div><div class="bd">pwa/ &middot; HTML, CSS, JS<br>Dashboard, link &amp; QR shield, password vault, health, alerts</div></div>
  <div class="box accent"><div class="bt">Scanner API</div><div class="bd">backend/ &middot; FastAPI + SQLite<br>/api/scan &middot; /api/alerts &middot; /api/overview</div></div>
  <div class="box"><div class="bt">Telegram bot</div><div class="bd">telegram_bot.py<br>Forward a message, get a verdict in seconds</div></div>
</div>
<div class="arch2">
  <div class="pill">VPS &amp; laptop agents &rarr; POST /api/alerts</div>
  <div class="pill">Browser &rarr; HaveIBeenPwned directly (5-char hash prefix only)</div>
</div>""",
        say="""The architecture has three cooperating pieces. First, a progressive web app that installs on your home screen. It is the security console, with a dashboard, a link and QR scanner, a password vault, a device health checklist, and an alert feed. Second, a small Fast A P I server written in Python. It is the brain that decides whether something is safe, suspicious, or high risk phishing, and it stores alerts in SQLite. Third, a private Telegram bot. You forward a scary message to it and get a verdict back in seconds. On the side, small agents on your server or laptop can push alerts into the feed, and the password breach check goes straight from your browser to Have I Been Pwned, never through your server.""",
    ),
    dict(
        tag="Feature 1",
        html="""
<h2>Feature: the Telegram scam checker</h2>
<ol class="steps">
  <li>Long-press a suspicious SMS / WhatsApp message &rarr; <b>Forward</b> to your private bot</li>
  <li>Bot checks the <b>chat-ID allow-list</b> &mdash; strangers get silence</li>
  <li><code>textscan.scan_message()</code> finds every link, incl. <b>hidden links</b> behind "Click here", and scores scam wording (English + Hinglish)</li>
  <li><code>scanner.scan_url()</code> judges each link</li>
  <li>Reply: verdict + reasons + <b>defanged</b> URL &nbsp;<code>hxxp://paypa1-login[.]com</code></li>
</ol>""",
        say="""Feature one is the Telegram scam checker. You long press a suspicious message and forward it to your own bot. The bot first checks that your chat I D is on an allow list, so strangers cannot use it as a free scanning service. The text scanner then finds every link, including hidden links behind words like click here, and scores the wording itself, for example threats that your account will be blocked, fake traffic challans, job offers that are too good to be true, or requests to install remote control apps. It even understands Hinglish phrases. Each link is judged by the URL scanner, and the bot replies with a verdict, the reasons, and a defanged version of the link, so you cannot tap it by accident.""",
    ),
    dict(
        tag="Feature 2",
        html=f"""
<div class="split">
  <div>
    <h2>Feature: link &amp; QR shield</h2>
    <table class="score">
      <tr><th>Signal</th><th>Points</th></tr>
      <tr><td>Typosquat (<code>paypa1</code>, <code>gooogle</code>)</td><td>50</td></tr>
      <tr><td>Brand only as subdomain (<code>paypal.com.evil.tk</code>)</td><td>45</td></tr>
      <tr><td>Direct <code>.apk</code> / <code>.exe</code> download</td><td>45</td></tr>
      <tr><td>Domain registered &lt; 7 days ago</td><td>40</td></tr>
      <tr><td>Raw IP host / invalid TLS</td><td>35</td></tr>
      <tr><td>Suspicious TLD (<code>.top</code>, <code>.xyz</code>)</td><td>20</td></tr>
    </table>
    <p class="note">Safe &lt; 25 &le; Suspicious &lt; 60 &le; High-Risk &nbsp;&middot;&nbsp; <i>one signal warns, several convict</i></p>
  </div>
  <img class="phone" src="{DOCS}scan-mobile.png">
</div>""",
        say="""Feature two is the link and QR shield inside the app. You paste a link, or scan a QR code, and the server scores it. Each warning sign adds points. A typosquat of a brand, like paypal spelled with the number one, adds fifty. A brand name used only as a subdomain adds forty five, and so does a direct download of an A P K file. A domain registered less than a week ago adds forty. The total maps to a verdict: below twenty five is safe, sixty or more is high risk phishing. A single weak hint stays below the suspicious line, so one signal warns but several signals convict. The result card shows a risk gauge, the full redirect journey, and one bar per scoring factor, so you can always see why. Optional VirusTotal and Google Safe Browsing lookups are layered on top.""",
    ),
    dict(
        tag="Code walkthrough",
        html=f"""
<h2>Code: catching look-alike domains &nbsp;<span class="path">backend/app/scanner.py</span></h2>
{SNIP0}
<p class="note">Every check returns a <code>Finding(points, code, message)</code> &mdash; pure functions, no network, easy to unit-test.</p>""",
        say="""Let's look at some code. In scanner dot p y, the skeleton function maps look alike characters to a common form. The digit one becomes the letter L, zero becomes O, R N becomes M, and Cyrillic letters become their Latin twins. So paypal spelled with a one, or with Russian letters, reduces to the same skeleton as the real brand. If the skeleton matches a brand but the registered domain is not the real one, it is a typosquat. A second check uses edit distance to flag names one letter away, like paypal with two L's. Every check returns a finding with points and a human readable reason, and they are pure functions with no network calls, which makes them very easy to unit test.""",
    ),
    dict(
        tag="Feature 3",
        html=f"""
<h2>Feature: private password breach check (k-anonymity) &nbsp;<span class="path">pwa/js/password.js</span></h2>
{SNIP1}
<div class="kanon"><span class="sent">5BAA6</span><span class="kept">1E4C9B93F3F0682250B6CF8331B7EE68FD8</span></div>
<p class="note">Sent: first 5 hex chars &nbsp;&middot;&nbsp; Kept on phone: the rest &nbsp;&middot;&nbsp; Match is done locally</p>""",
        say="""Feature three is the password vault. You want to know if a password has appeared in a data breach, without sending the password anywhere. The app hashes the password with SHA one on the phone, then sends only the first five characters of that hash to Have I Been Pwned. The service returns hundreds of matching hash endings, and the phone searches that list locally. The server only learns that you are interested in one of many hashes. This is called k anonymity. The request also asks for padded responses, sends no cookies and no referrer, and goes directly from the browser, never through your own server. Strength is estimated locally with zero network requests, and a test proves that.""",
    ),
    dict(
        tag="Feature 4",
        html=f"""
<div class="split">
  <div>
    <h2>Feature: security console</h2>
    <ul class="big-list small">
      <li><b>Posture ring</b> from the on-device health checklist</li>
      <li><b>Tiles</b>: links checked, threats caught, open alerts</li>
      <li><b>7-day chart</b> of verdicts (counts only &mdash; no URLs stored)</li>
      <li><b>Alert feed</b> from VPS / laptop agents, cached offline</li>
      <li><b>Honest empty states</b>: "Server not connected", offline, no data</li>
      <li>Works <b>offline</b> via service worker</li>
    </ul>
  </div>
  <img class="phone" src="{DOCS}home-mobile.png">
</div>""",
        say="""Feature four is the security console on the home screen. It follows the pattern of enterprise security products: status first, evidence second, actions third. A posture ring is driven by a device health checklist that stays only on your phone. Tiles show links checked, threats caught and open alerts, and a seven day chart shows verdicts over time. The server stores only daily counts for that chart, never the URLs or message text. Alerts from your server and laptop agents appear in a feed that is cached for offline viewing. And when there is no data or no connection, the app says so honestly instead of showing fake numbers.""",
    ),
    dict(
        tag="Security engineering",
        html=f"""
<h2>Secure by design &nbsp;<span class="path">backend/app/netsafe.py</span></h2>
{SNIP2}
<div class="grid">
  <div>SSRF guard re-checked at every redirect hop</div>
  <div>API returns 503 without a token (unless DEV_MODE)</div>
  <div>Separate phone &amp; agent tokens, constant-time compare</div>
  <div>Per-IP &amp; per-chat rate limits</div>
  <div>Strict CSP, <code>textContent</code> only &mdash; no <code>innerHTML</code></div>
  <div>No message content in logs; plain-text bot replies</div>
</div>""",
        say="""The project is also a lesson in secure engineering. Because the server expands short links and probes TLS certificates on links that strangers control, it has a server side request forgery guard. Every address a host resolves to must be a public internet address, so a link to localhost or the cloud metadata address cannot make the server attack itself. It fails closed, and is re checked at every redirect hop. The A P I refuses to run without a token unless dev mode is on. The phone and the agents use separate tokens, compared in constant time. There are rate limits per I P and per Telegram chat, a strict content security policy, no inner H T M L anywhere, and logs never contain message text.""",
    ),
    dict(
        tag="Code design & testing",
        html="""
<h2>Code design &amp; testing</h2>
<div class="arch">
  <div class="box"><div class="bt">main.py</div><div class="bd">thin FastAPI adapter<br>routes &rarr; Service calls</div></div>
  <div class="arrow">&rarr;</div>
  <div class="box accent"><div class="bt">service.py</div><div class="bd">all request logic, auth,<br>rate limits, headers<br><i>knows nothing about FastAPI</i></div></div>
  <div class="arrow">&rarr;</div>
  <div class="box"><div class="bt">scanner &middot; textscan &middot; netsafe &middot; intel &middot; rdap</div><div class="bd">stdlib-only detection logic</div></div>
</div>
<div class="stats">
  <div><span>195</span>pytest tests</div>
  <div><span>23</span>Playwright browser tests</div>
  <div><span>3/3</span>deliberate mutations caught</div>
  <div><span>CI</span>GitHub Actions</div>
</div>""",
        say="""A key design rule: service dot p y contains all of the request logic and knows nothing about Fast A P I. The main dot p y file only translates H T T P requests into service calls. That is why the back end test suite, around one hundred and ninety five tests, runs in under a second with no web server, and why the framework could be swapped later. The scanner uses only the Python standard library, which shrinks the supply chain attack surface. Twenty three Playwright tests drive the app in headless Chrome, checking offline mode, XSS safety, and that the password never leaves the device. The tests were even deliberately broken to prove they can fail, and every mutation was caught.""",
    ),
    dict(
        tag="Drawbacks 1",
        html="""
<h2 class="warn">Drawbacks: platform &amp; scope limits</h2>
<ul class="big-list small">
  <li><b>Not automatic</b> &mdash; cannot read SMS / WhatsApp; you must forward or paste</li>
  <li><b>Cannot block</b> anything, or detect malware already on the phone</li>
  <li><b>Privacy trade-off</b> &mdash; forwarding takes a message out of WhatsApp's end-to-end encryption, through Telegram's servers and your VPS</li>
  <li><b>iOS gaps</b> &mdash; no in-app QR decoding (BarcodeDetector), no share target, limited push</li>
  <li><b>Needs HTTPS + a VPS</b> to install on a phone; self-hosting effort</li>
  <li><b>Personal scale</b> &mdash; no multi-user roles, SSO or audit exports</li>
</ul>""",
        say="""Now the drawbacks, starting with platform and scope limits. Aegis is not automatic. It cannot read your SMS or WhatsApp, so you must forward or paste each message yourself. It cannot block anything, and it cannot detect malware that is already on your phone. Forwarding a message to the bot takes it out of WhatsApp's end to end encryption, so it passes through Telegram's servers and your own server. On iPhone, in app QR decoding and share to app do not work, and push notifications are limited. You need H T T P S and your own server to install it, which is real setup effort. And it is personal scale, with no multi user roles, single sign on or audit exports.""",
    ),
    dict(
        tag="Drawbacks 2",
        html="""
<h2 class="warn">Drawbacks: detection &amp; verification limits</h2>
<ul class="big-list small">
  <li><b>Heuristic false negatives</b> &mdash; a clean, older, innocent-looking domain can score Safe; no page-content or certificate-transparency analysis</li>
  <li><b>False positives</b> &mdash; real look-alike brands need an allow-list</li>
  <li><b>Language coverage</b> &mdash; English + Hinglish only</li>
  <li><b>Password meter</b> is a teaching tool, ~400-word list, not <code>zxcvbn</code></li>
  <li><b>Residual risks</b> &mdash; DNS rebinding, 5-char prefix visible to observers</li>
  <li><b>Not yet verified for real</b> &mdash; live VirusTotal / Safe Browsing / Telegram / HIBP calls and real-phone testing were mocked or not run</li>
</ul>""",
        say="""The second group of drawbacks is about detection and verification. Heuristics can miss a phishing page on a clean, older, innocent looking domain, and there is no page content analysis or certificate transparency check yet. Real brands that look like other brands can trigger false positives, so an allow list is needed. Scam wording is only covered in English and Hinglish. The password strength meter is a transparent teaching tool with a small word list, not a mature library like zxcvbn. Some residual risks remain, such as D N S rebinding. And honestly, live calls to VirusTotal, Safe Browsing, Telegram and Have I Been Pwned, plus testing on a real phone, were mocked or not yet run, so they should be verified with your own keys and device.""",
    ),
    dict(
        tag="Wrap-up",
        html="""
<div class="center">
  <h2>Takeaways</h2>
  <ul class="big-list small left">
    <li>When the OS sandbox blocks automation, make the human step <b>one tap</b></li>
    <li>Layer explainable heuristics with threat intel &mdash; take the <b>worst</b> signal</li>
    <li>Privacy by design: k-anonymity, on-device data, counts not content</li>
    <li>Next: page-content sandboxing, more languages, <code>zxcvbn</code>, real-device testing</li>
  </ul>
  <p class="sub">"Safe" never means guaranteed &mdash; stay sceptical.</p>
</div>""",
        say="""To wrap up. Aegis shows that when the operating system blocks automation, you can redesign so the human performs one simple step. It layers explainable heuristics with threat intelligence and always takes the worst signal. And it is private by design, with k anonymity, on device data, and counts instead of content. Good next steps would be page content sandboxing, more languages, a stronger password estimator, and testing on real phones. Remember, a safe verdict never means guaranteed. Stay sceptical, and thanks for watching.""",
    ),
]
