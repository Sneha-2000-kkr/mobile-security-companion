from app.scanner import VERDICT_HIGH, VERDICT_SAFE, VERDICT_SUSPICIOUS, ScanConfig
from app.textscan import analyze_text, extract_urls, scan_message

OFF = ScanConfig(online=False)


def test_extract_urls_handles_punctuation_defanged_and_shorteners():
    t = ("Pay now: http://a-b.example/x?y=1, or visit www.example.org/pay. Also bit.ly/3abc! "
         "and hxxp://evil[.]top/p (see https://ok.example/a).")
    assert extract_urls(t) == ["http://a-b.example/x?y=1", "www.example.org/pay", "bit.ly/3abc",
                               "http://evil.top/p", "https://ok.example/a"]


def test_extract_urls_ignores_plain_words_and_dedupes():
    assert extract_urls("see readme.txt or e.g. foo.bar and i.e. nothing") == []
    assert extract_urls("https://x.example/a https://X.example/a") == ["https://x.example/a"]


def test_legit_otp_message_is_not_flagged():
    t = "123456 is your OTP for login. Do not share this OTP with anyone, including bank staff."
    assert analyze_text(t)["score"] == 0
    assert scan_message(t, OFF)["verdict"] == VERDICT_SAFE


def test_asking_for_otp_is_flagged():
    r = analyze_text("Please share your OTP to avoid account block")
    assert {x["code"] for x in r["reasons"]} >= {"asks_secret", "account_threat"}


def test_classic_indian_sms_scam_is_high_risk():
    t = ("Dear customer, your SBI account will be blocked today. Update KYC urgently: http://sbi-kyc-update.top/login "
         "or call 9876543210")
    r = scan_message(t, OFF)
    assert r["verdict"] == VERDICT_HIGH and len(r["links"]) == 1
    assert any("SBI" in x["message"].upper() or "sbi" in x["message"] for x in r["top_reasons"])


def test_text_only_scam_without_link_is_still_caught():
    r = scan_message("Congratulations! You have won a lottery prize. Pay the processing fee today to release it.", OFF)
    assert r["verdict"] in (VERDICT_SUSPICIOUS, VERDICT_HIGH)
    assert any("wording only" in n for n in r["notes"])


def test_calm_words_cannot_dilute_a_bad_link():
    r = scan_message("hey, check this out lol http://paypa1-login.com", OFF)
    assert r["verdict"] == VERDICT_HIGH


def test_forwarded_example_message():
    t = "Gmail: Your PayPal is limited, verify now " + \
        "https://www.google.com/url?q=http://paypa1-login.com&source=gmail&ust=1795156542138000&sa=E"
    r = scan_message(t, OFF)
    assert r["verdict"] == VERDICT_HIGH and r["links"][0]["final_url"] == "http://paypa1-login.com"


def test_link_limit_is_reported():
    t = " ".join(f"https://site{i}.example/" for i in range(8))
    r = scan_message(t, OFF, max_urls=5)
    assert len(r["links"]) == 5 and any("first 5 of 8" in n for n in r["notes"])
