"""Headless-browser tests of the PWA: rendering, installability, offline cache, XSS safety, password privacy."""
import hashlib
import json
import re

import pytest
from playwright.sync_api import expect

from app import alerts, stats
from tests.e2e.conftest import MOBILE, TOKEN

pytestmark = pytest.mark.e2e
EXAMPLE = "https://www.google.com/url?q=http://paypa1-login.com&source=gmail&ust=1795156542138000&sa=E"


def sw_controlled(page, timeout_ms=15000):
    """Wait until the service worker controls the page. (We poll with evaluate(): Playwright's
    wait_for_function uses eval(), which our strict CSP correctly forbids.)"""
    for _ in range(timeout_ms // 100):
        if page.evaluate("navigator.serviceWorker.controller !== null"):
            return
        page.wait_for_timeout(100)
    raise AssertionError("service worker never took control of the page")


# ------------------------------------------------------------------ rendering / mobile UI
def test_renders_mobile_first_dark_ui_without_errors(page, server, fresh_alerts):
    page.goto(server["url"])
    expect(page.locator("#screen-title")).to_have_text("Overview")
    tabs = page.locator(".nav button")
    assert tabs.count() == 5
    assert page.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(7, 11, 20)"
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")   # no sideways scroll
    for i in range(5):                                                                  # thumb-friendly tap targets
        assert tabs.nth(i).bounding_box()["height"] >= 44
    assert page.errors == [], page.errors                                               # includes CSP violations


def test_tabs_switch(page, server, fresh_alerts):
    page.goto(server["url"])
    for tab, title in [("scan", "Link & QR protection"), ("password", "Password vault"), ("health", "Device & network health"),
                       ("alerts", "Security alerts"), ("home", "Overview")]:
        page.locator(f'.nav button[data-tab="{tab}"]').click()
        expect(page.locator("#screen-title")).to_have_text(title)
        expect(page.locator(f"#tab-{tab}")).to_be_visible()


# ------------------------------------------------------------------ PWA compliance
def test_manifest_and_icons_are_installable(page, ctx, server):
    page.goto(server["url"])
    href = page.locator('link[rel="manifest"]').get_attribute("href")
    m = ctx.request.get(server["url"] + href).json()
    assert m["display"] == "standalone" and m["start_url"] == "/" and m["name"] and m["short_name"]
    assert m["theme_color"] == "#070b14" and m["background_color"] == "#070b14" and m["short_name"] == "Aegis"
    sizes = {(i["sizes"], i["purpose"]) for i in m["icons"]}
    assert {("192x192", "any"), ("512x512", "any"), ("512x512", "maskable")} <= sizes
    for icon in m["icons"]:
        r = ctx.request.get(server["url"] + icon["src"])
        assert r.status == 200 and r.headers["content-type"] == "image/png"
        w, h = int.from_bytes(r.body()[16:20], "big"), int.from_bytes(r.body()[20:24], "big")
        assert f"{w}x{h}" == icon["sizes"]
    assert m["share_target"]["params"]["url"] == "url"
    assert page.locator('meta[name="viewport"]').get_attribute("content").startswith("width=device-width")
    assert page.locator('meta[name="theme-color"]').get_attribute("content") == "#070b14"
    assert page.locator('link[rel="apple-touch-icon"]').count() == 1


def test_service_worker_registers_and_precaches_the_shell(page, server):
    page.goto(server["url"])
    sw_controlled(page)
    keys = page.evaluate("caches.open('msc-shell-v2').then(c => c.keys()).then(ks => ks.map(k => new URL(k.url).pathname))")
    for needed in ["/", "/index.html", "/app.css", "/manifest.json", "/js/app.js", "/js/password.js", "/js/ui.js", "/js/overview.js", "/js/posture.js", "/icons/icon-512.png"]:
        assert needed in keys, (needed, keys)


def test_app_shell_loads_offline(page, ctx, server, fresh_alerts):
    page.goto(server["url"])
    sw_controlled(page)
    ctx.set_offline(True)
    page.reload()
    expect(page.locator("#screen-title")).to_have_text("Overview")
    expect(page.locator("#offline-banner")).to_be_visible()
    # features that need the network fail safe: the user is told the link is unverified
    page.locator('.nav button[data-tab="scan"]').click()
    page.locator("#scan-input").fill("http://example.org")
    page.locator("#scan-btn").click()
    expect(page.locator("#scan-result")).to_contain_text("UNVERIFIED")
    # purely local features keep working offline
    page.locator('.nav button[data-tab="password"]').click()
    page.locator("#pw-input").fill("correct horse battery staple")
    expect(page.locator("#pw-stats")).to_contain_text("bits")
    ctx.set_offline(False)


def test_last_alerts_are_available_offline(page, ctx, server, fresh_alerts):
    alerts.add_alert(fresh_alerts, "vps", "high", "SSH brute force from 203.0.113.50", "52 failed logins in 2 min")
    page.goto(server["url"])
    sw_controlled(page)
    page.locator('.nav button[data-tab="alerts"]').click()
    expect(page.locator("#al-list")).to_contain_text("SSH brute force")
    page.locator("#al-refresh").click()                    # a SW-controlled fetch -> stored in the data cache
    expect(page.locator("#al-status")).to_contain_text("Updated")
    ctx.set_offline(True)
    page.reload()
    page.locator('.nav button[data-tab="alerts"]').click()
    expect(page.locator("#al-list")).to_contain_text("SSH brute force")
    expect(page.locator("#al-status")).to_contain_text("Offline copy")
    ctx.set_offline(False)


# ------------------------------------------------------------------ scanning UI
def test_scan_example_url_shows_high_risk_and_defanged_destination(page, server, fresh_alerts):
    page.goto(server["url"])
    page.locator('.nav button[data-tab="scan"]').click()
    page.locator("#scan-input").fill(EXAMPLE)
    page.locator("#scan-btn").click()
    res = page.locator("#scan-result")
    expect(res).to_contain_text("High-Risk Phishing")
    expect(res).to_contain_text("paypal")
    expect(res.locator(".trail li.final .mono")).to_have_text("hxxp://paypa1-login[.]com")
    expect(res.locator(".trail")).to_contain_text("www[.]google[.]com")          # the wrapper hop is shown too
    assert res.locator("a").count() == 0                   # nothing in the result is tappable
    assert page.errors == []


def test_safe_url_result(page, server, fresh_alerts):
    page.goto(server["url"])
    page.locator('.nav button[data-tab="scan"]').click()
    page.locator("#scan-input").fill("https://en.wikipedia.org/wiki/Phishing")
    page.locator("#scan-btn").click()
    expect(page.locator("#scan-result .verdict-title")).to_contain_text("Safe")


def test_share_target_autofills_and_scans_then_cleans_the_address_bar(page, server, fresh_alerts):
    page.goto(server["url"] + "/?url=http%3A%2F%2Fpaypa1-login.com&text=verify+now")
    expect(page.locator("#scan-result")).to_contain_text("High-Risk Phishing")
    assert "paypa1-login.com" in page.locator("#scan-input").input_value()
    assert page.evaluate("location.search") == ""


def test_wrong_token_gives_actionable_message(browser, server):
    c = browser.new_context(**MOBILE)       # no token seeded
    p = c.new_page()
    p.goto(server["url"])
    p.locator('.nav button[data-tab="scan"]').click()
    p.locator("#scan-input").fill("http://example.org")
    p.locator("#scan-btn").click()
    expect(p.locator("#scan-result")).to_contain_text("API token")
    c.close()


def test_qr_scanner_degrades_gracefully_without_barcode_detector(browser, server):
    c = browser.new_context(**MOBILE)
    c.add_init_script("delete window.BarcodeDetector")
    p = c.new_page()
    p.goto(server["url"])
    p.locator('.nav button[data-tab="scan"]').click()
    p.locator("#qr-btn").click()
    expect(p.locator("#qr-unsupported")).to_be_visible()
    c.close()


# ------------------------------------------------------------------ XSS
def test_alert_text_from_the_network_is_never_rendered_as_html(page, server, fresh_alerts):
    alerts.add_alert(fresh_alerts, "evil<img src=x onerror=window.__xss=0>", "high",
                     '<img src=x onerror="window.__xss=1">', '<script>window.__xss=2</script><b>bold</b>')
    page.goto(server["url"])
    page.locator('.nav button[data-tab="alerts"]').click()
    expect(page.locator("#al-list")).to_contain_text("<img src=x")        # shown literally as text
    page.wait_for_timeout(300)
    assert page.evaluate("window.__xss") is None
    assert page.locator("#al-list img, #al-list script, #al-list b").count() == 0
    assert page.errors == []


# ------------------------------------------------------------------ hygiene
def test_posture_checklist_persists_on_device(page, server, fresh_alerts):
    page.goto(server["url"])
    page.locator('.nav button[data-tab="health"]').click()
    expect(page.locator("#hy-ring .ring-num")).to_have_text("0")
    page.locator("#hy-os").check()
    page.locator("#hy-mfa").check()
    assert page.locator("#hy-ring .ring-num").inner_text() != "0"
    page.reload()
    page.locator('.nav button[data-tab="health"]').click()
    assert page.locator("#hy-os").is_checked() and page.locator("#hy-mfa").is_checked()
    assert not page.locator("#hy-lock").is_checked()


def test_ip_check_uses_own_server_and_degrades_without_cloudflare(page, server, fresh_alerts):
    page.route("https://www.cloudflare.com/cdn-cgi/trace", lambda r: r.fulfill(
        status=200, body="fl=1\nip=203.0.113.7\nloc=IN\nwarp=off\n"))
    page.goto(server["url"])
    page.locator('.nav button[data-tab="health"]').click()
    page.locator("#ip-btn").click()
    out = page.locator("#ip-out")
    expect(out).to_contain_text("203.0.113.7")
    expect(out).to_contain_text("Same address")
    expect(out).to_contain_text("IN")


# ------------------------------------------------------------------ password privacy (k-anonymity)
PW_FOUND = "correct-horse-test-pw-1"
PW_CLEAN = "Zq8!vLm2#unique-never-leaked"


def _hibp_mock(pw, count):
    full = hashlib.sha1(pw.encode()).hexdigest().upper()
    suffix = full[5:]
    decoys = "\n".join(f"{hashlib.sha1(str(i).encode()).hexdigest().upper()[5:]}:{i % 5}" for i in range(30))
    body = decoys + (f"\n{suffix}:{count}" if count else "")
    return full[:5], full, body


@pytest.mark.parametrize("pw,count,expected", [(PW_FOUND, 42, "42 times"), (PW_CLEAN, 0, "Not found")])
def test_password_check_sends_only_a_5_char_hash_prefix(browser, server, pw, count, expected):
    ctx = browser.new_context(service_workers="block", **MOBILE)    # SW off: we want to see every request
    p = ctx.new_page()
    prefix, full, body = _hibp_mock(pw, count)
    seen = []
    ctx.on("request", lambda r: seen.append({"url": r.url, "headers": r.headers, "post": r.post_data or ""}))
    hibp = []

    def fulfill(route):
        hibp.append(route.request.url)
        route.fulfill(status=200, headers={"access-control-allow-origin": "*", "content-type": "text/plain"}, body=body)

    p.route("https://api.pwnedpasswords.com/**", fulfill)
    p.goto(server["url"])
    p.locator('.nav button[data-tab="password"]').click()
    assert p.locator("#pw-input").get_attribute("type") == "password"       # masked by default
    p.locator("#pw-input").fill(pw)
    p.locator("#pw-check").click()
    expect(p.locator("#pw-leak")).to_contain_text(expected)

    assert hibp == [f"https://api.pwnedpasswords.com/range/{prefix}"]       # exactly one call, 5 hex chars
    assert re.fullmatch(r"https://api\.pwnedpasswords\.com/range/[0-9A-F]{5}", hibp[0])
    wire = json.dumps(seen).upper()
    assert pw.upper() not in wire, "password appeared in a network request"
    assert full[5:] not in wire, "hash suffix appeared in a network request"
    assert full not in wire, "full hash appeared in a network request"
    hreq = [s for s in seen if "pwnedpasswords" in s["url"]][0]
    assert hreq["headers"].get("add-padding") == "true" and "referer" not in hreq["headers"]
    # nothing about the password is persisted
    stored = p.evaluate("JSON.stringify([localStorage, sessionStorage, document.cookie])")
    assert pw not in stored and full[5:] not in stored.upper()
    ctx.close()


def test_password_meter_updates_locally_with_no_network_at_all(browser, server):
    ctx = browser.new_context(service_workers="block", **MOBILE)
    p = ctx.new_page()
    p.goto(server["url"])
    p.locator('.nav button[data-tab="password"]').click()
    reqs = []
    ctx.on("request", lambda r: reqs.append(r.url))
    p.locator("#pw-input").fill("password")
    expect(p.locator("#pw-label")).to_have_text("Very weak")
    p.locator("#pw-input").fill("Qm7#vL2$xP9!kD4z")
    expect(p.locator("#pw-label")).to_have_text("Strong")
    p.locator("#pw-toggle").click()
    assert p.locator("#pw-input").get_attribute("type") == "text"
    assert reqs == [], reqs          # typing a password makes ZERO requests
    ctx.close()


def test_leak_check_failure_is_reported_not_swallowed(browser, server):
    ctx = browser.new_context(service_workers="block", **MOBILE)
    p = ctx.new_page()
    p.route("https://api.pwnedpasswords.com/**", lambda r: r.fulfill(
        status=503, headers={"access-control-allow-origin": "*"}, body="down"))
    p.goto(server["url"])
    p.locator('.nav button[data-tab="password"]').click()
    p.locator("#pw-input").fill("whatever-pw")
    p.locator("#pw-check").click()
    expect(p.locator("#pw-leak")).to_contain_text("Could not run the check")   # never a false "not found"
    ctx.close()


# ------------------------------------------------------------------ dashboard + layout
def test_home_dashboard_shows_real_numbers_from_the_server(page, server, fresh_alerts):
    for v, n in (("High-Risk Phishing", 3), ("Suspicious", 2), ("Safe", 4)):
        for _ in range(n):
            stats.record_scan(fresh_alerts, v)
    alerts.add_alert(fresh_alerts, "vps", "critical", "Root login from new country", "IN -> RO")
    page.goto(server["url"])
    tiles = page.locator("#home-body .tile")
    expect(tiles.nth(0)).to_contain_text("9")                        # links checked
    expect(tiles.nth(1)).to_contain_text("3")                        # threats caught
    expect(tiles.nth(3)).to_contain_text("1")                        # open (high+critical) alerts
    expect(page.locator("#conn-label")).to_have_text("Connected")
    expect(page.locator("#home-body .hero h2")).to_have_text("Action needed")   # unreviewed critical alert
    assert page.locator("#home-body svg.chart rect").count() >= 3
    expect(page.locator("#home-body")).to_contain_text("Root login from new country")
    # opening the alerts marks them reviewed -> status returns to calm
    page.locator('.nav button[data-tab="alerts"]').click()
    expect(page.locator("#al-list")).to_contain_text("Root login")
    page.locator('.nav button[data-tab="home"]').click()
    expect(page.locator("#home-body .hero h2")).to_have_text("Needs attention")   # reviewed -> alert no longer "Action needed" (posture is still 0%)
    assert page.errors == []


def test_home_without_token_explains_how_to_connect(browser, server, fresh_alerts):
    c = browser.new_context(**MOBILE)            # no token seeded
    p = c.new_page()
    p.goto(server["url"])
    expect(p.locator("#home-body .hero h2")).to_have_text("Server not connected")
    expect(p.locator("#conn-label")).to_have_text("Token needed")
    p.locator("#home-body .hero button", has_text="Open settings").click()
    expect(p.locator("#settings")).to_be_visible()
    c.close()


def test_recent_checks_store_no_message_text(page, server, fresh_alerts):
    page.goto(server["url"])
    page.locator('.nav button[data-tab="scan"]').click()
    page.locator("#scan-input").fill("secret words here " + EXAMPLE)
    page.locator("#scan-btn").click()
    expect(page.locator("#history-list")).to_contain_text("paypa1-login[.]com")
    stored = page.evaluate("localStorage.getItem('msc_history')")
    assert "secret words" not in stored and "http" not in stored


def test_clear_on_device_data(page, server, fresh_alerts):
    page.goto(server["url"])
    page.locator('.nav button[data-tab="scan"]').click()
    page.locator("#scan-input").fill("https://example.org")
    page.locator("#scan-btn").click()
    expect(page.locator("#history-list")).to_contain_text("example[.]org")
    page.locator("#settings-btn").click()
    with page.expect_navigation():
        page.locator("#clear-data").click()
    page.wait_for_load_state()
    assert page.evaluate("localStorage.getItem('msc_history')") is None
    assert page.evaluate("localStorage.getItem('msc_token')") is not None      # token is kept


def test_desktop_uses_a_left_navigation_rail(browser, server, fresh_alerts):
    c = browser.new_context(viewport={"width": 1280, "height": 860})
    c.add_init_script(f"try{{localStorage.setItem('msc_token','{TOKEN}')}}catch(e){{}}")
    p = c.new_page()
    p.goto(server["url"])
    nav = p.locator("nav.nav").bounding_box()
    main = p.locator("main").bounding_box()
    assert nav["x"] == 0 and 230 <= nav["width"] <= 270 and nav["height"] >= 800     # left rail
    assert main["x"] >= nav["x"] + nav["width"]
    expect(p.locator(".nav-brand")).to_be_visible()
    c.close()
