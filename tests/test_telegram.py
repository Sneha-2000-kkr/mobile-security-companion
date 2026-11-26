from app.scanner import ScanConfig
from app.service import RateLimiter, Service, Settings
from app.telegram_bot import Bot, build_reply, parse_allowed

OFF = ScanConfig(online=False)
EXAMPLE = "https://www.google.com/url?q=http://paypa1-login.com&source=gmail&ust=1795156542138000&sa=E"


class FakeApi:
    def __init__(self):
        self.calls = []

    def __call__(self, token, method, payload, timeout=40):
        self.calls.append((method, payload))
        return {"ok": True}


def update(text, chat=111, entities=None):
    msg = {"message_id": 1, "chat": {"id": chat}, "text": text}
    if entities:
        msg["entities"] = entities
    return {"update_id": 1, "message": msg}


def make_bot(allowed=(111,), limiter=None):
    api = FakeApi()
    return Bot("TOKEN", set(allowed), OFF, limiter, api=api), api


def test_forwarded_phishing_message_gets_a_high_risk_reply_with_defanged_links():
    bot, api = make_bot()
    reply = bot.handle_update(update("Your PayPal is limited, verify now " + EXAMPLE))
    method, payload = api.calls[-1]
    assert method == "sendMessage" and payload["chat_id"] == 111
    assert "HIGH-RISK PHISHING" in reply and "🔴" in reply
    assert "hxxp://paypa1-login[.]com" in reply
    assert "paypa1-login.com" not in reply and "http://" not in reply     # nothing tappable in the reply
    assert payload["link_preview_options"] == {"is_disabled": True}
    assert "parse_mode" not in payload                                     # plain text: no markup injection


def test_safe_link_reply():
    bot, _ = make_bot()
    reply = bot.handle_update(update("https://en.wikipedia.org/wiki/Phishing"))
    assert "SAFE" in reply and "🟢" in reply


def test_hidden_hyperlink_targets_are_scanned():
    # Telegram shows "Click here" but the real URL lives in a text_link entity.
    bot, _ = make_bot()
    reply = bot.handle_update(update("Click here to verify", entities=[
        {"type": "text_link", "offset": 0, "length": 10, "url": "http://paypa1-login.com/v"}]))
    assert "HIGH-RISK" in reply


def test_strangers_get_silence_but_can_learn_their_chat_id():
    bot, api = make_bot(allowed=(111,))
    assert bot.handle_update(update("http://paypa1-login.com", chat=999)) is None
    assert api.calls == []                                                 # no scan oracle for strangers
    reply = bot.handle_update(update("/start", chat=999))
    assert "999" in reply and "TELEGRAM_ALLOWED_CHAT_IDS" in reply


def test_commands_and_non_text():
    bot, _ = make_bot()
    assert "Forward or paste" in bot.handle_update(update("/start"))
    assert "Forward or paste" in bot.handle_update(update("/help@MyBot"))
    assert "only read text" in bot.handle_update({"update_id": 2, "message": {"chat": {"id": 111}, "photo": [{}]}})
    assert bot.handle_update({"update_id": 3}) is None


def test_per_chat_rate_limit():
    bot, _ = make_bot(limiter=RateLimiter(1))
    assert "SAFE" in bot.handle_update(update("https://example.org"))
    assert "Slow down" in bot.handle_update(update("https://example.org"))


def test_reply_is_capped_for_telegram_limit():
    assert len(build_reply("https://x.example/ " * 500, OFF)) <= 3500


def test_parse_allowed():
    assert parse_allowed("123, -456 ,abc,") == {123, -456}


def test_webhook_checks_secret_and_dispatches(tmp_path):
    api = FakeApi()
    s = Service(Settings(api_token="t", tg_token="TOKEN", tg_allowed=frozenset({111}), tg_secret="s3cret",
                         db_path=str(tmp_path / "a.db")), OFF, tg_api=api)
    assert s.telegram_update(update("https://example.org"), "wrong")[0] == 401
    assert api.calls == []
    assert s.telegram_update(update("https://example.org"), "s3cret")[0] == 200
    assert api.calls and api.calls[0][0] == "sendMessage"
    assert Service(Settings(api_token="t", db_path=str(tmp_path / "b.db")), OFF).telegram_update({}, "x")[0] == 503
