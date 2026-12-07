"""
Automated tests for the phishing checker.

Run them with:  python -m pytest
Each test gives the checker an input and checks the result is what we expect.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phishing_checker import analyse, check_url, get_main_domain, is_ip_address  # noqa: E402


def reasons(findings):
    """Join all reasons into one lowercase string, so tests can search it."""
    return " ".join(reason for _, reason in findings).lower()


# --- Helpers -----------------------------------------------------------------

def test_main_domain_simple():
    assert get_main_domain("login.paypal.com") == "paypal.com"


def test_main_domain_two_part_ending():
    assert get_main_domain("retail.onlinesbi.sbi.co.in") == "sbi.co.in"


def test_ip_address_detection():
    assert is_ip_address("192.168.1.10")
    assert not is_ip_address("google.com")


# --- Safe URLs should be low risk -------------------------------------------------

def test_official_google_is_low_risk():
    result = analyse("https://accounts.google.com/signin")
    assert result["level"] == "low"
    assert "official website" in reasons(result["findings"])


def test_official_indian_bank_is_low_risk():
    assert analyse("https://www.sbi.co.in/").get("level") == "low"


def test_normal_site_is_low_risk():
    assert analyse("https://www.wikipedia.org/wiki/Phishing")["level"] == "low"


# --- Phishing URLs should be caught -----------------------------------------------

def test_lookalike_paypal_is_high_risk():
    result = analyse("http://paypa1-secure-login.xyz/verify")
    assert result["level"] == "high"
    assert "swapped characters" in reasons(result["findings"])


def test_brand_name_on_wrong_site():
    findings = check_url("https://paypal.com.account-check.net/login")
    assert "mentions 'paypal'" in reasons(findings)


def test_ip_address_url():
    assert "ip address" in reasons(check_url("http://45.33.12.9/bank/login"))


def test_at_symbol_trick():
    assert "'@'" in reasons(check_url("http://google.com@evil-site.ru/"))


def test_link_shortener():
    assert "shortener" in reasons(check_url("https://bit.ly/3abcXYZ"))


def test_punycode():
    assert "punycode" in reasons(check_url("https://xn--pypal-4ve.com"))


def test_http_flagged_only_when_written():
    assert "https" in reasons(check_url("http://example.com"))
    assert "https" not in reasons(check_url("example.com"))


# --- Email text -------------------------------------------------------------------

PHISHING_EMAIL = """Dear Customer,
Unusual activity was found on your SBI account. Your account will be suspended
within 24 hours. Verify your account immediately and confirm your OTP here:
http://sbi-kyc-update.xyz/login
"""

SAFE_EMAIL = """Hi Jishnu,
Thanks for coming to the team meeting today. The notes are attached.
See you on Monday.
"""


def test_phishing_email_is_high_risk():
    result = analyse(PHISHING_EMAIL)
    text = reasons(result["findings"])
    assert result["kind"] == "email"
    assert result["level"] == "high"
    assert "urgent" in text
    assert "otp" in text
    assert "generic greeting" in text
    assert "sbi-kyc-update.xyz" in text


def test_safe_email_is_low_risk():
    result = analyse(SAFE_EMAIL)
    assert result["level"] == "low"
    assert result["findings"] == []


def test_prize_email():
    assert "prizes" in reasons(analyse("Congratulations, you have won a free gift! Claim now.")["findings"])


# --- Edge cases -------------------------------------------------------------------

def test_empty_input():
    result = analyse("   ")
    assert result["kind"] == "empty"
    assert result["score"] == 0


def test_score_matches_findings():
    result = analyse("http://paypa1-secure-login.xyz/verify")
    assert result["score"] == sum(points for points, _ in result["findings"])
