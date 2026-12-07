"""
Phishing URL / Email Checker - version 2
Author: Jishnu Jayachandran

Checks a URL or a piece of email text for common phishing warning signs
and gives a risk score (Low / Medium / High) with the reasons.

It only looks at the text you give it. It never opens the link,
so it is safe to paste suspicious URLs.

Run in the terminal:  python phishing_checker.py
Run as a web page:    python app.py   (see README.md)
"""

import ipaddress
import re
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Data the checks use. Add more entries as you learn about new tricks.
# ---------------------------------------------------------------------------

# Brands that phishers often copy, with their real domains.
BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "paytm": ["paytm.com"],
    "flipkart": ["flipkart.com"],
}

# Every real brand domain in one set, so we can quickly tell if a site is official.
OFFICIAL_DOMAINS = {domain for domains in BRANDS.values() for domain in domains}

URL_SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly", "rb.gy"]

SUSPICIOUS_TLDS = [".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".click", ".link", ".rest", ".work"]

SUSPICIOUS_URL_WORDS = ["login", "verify", "update", "secure", "account", "banking", "confirm", "password", "signin", "wallet"]

URGENT_PHRASES = [
    "urgent", "immediately", "within 24 hours", "account will be suspended", "account suspended",
    "verify your account", "unusual activity", "final warning", "act now", "limited time",
    "your account has been locked", "click here",
]

SENSITIVE_REQUESTS = [
    "password", "otp", "one time password", "pin", "cvv", "card number", "bank details",
    "aadhaar", "pan number", "login details", "credentials",
]

PRIZE_PHRASES = ["you have won", "lottery", "prize", "reward", "free gift", "cashback", "claim now"]

GENERIC_GREETINGS = ["dear customer", "dear user", "dear sir/madam", "dear account holder", "dear valued customer"]

# Common look-alike swaps: paypa1 -> paypal, g00gle -> google
LOOKALIKE_SWAPS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s"})

# Domains with two-part endings, so "sbi.co.in" is treated as one site.
TWO_PART_ENDINGS = ["co.in", "co.uk", "com.au", "org.in", "net.in", "gov.in", "ac.in"]

# Score limits for the three risk levels.
HIGH_RISK_SCORE = 6
MEDIUM_RISK_SCORE = 3


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_main_domain(host):
    """Return the main site name, e.g. 'login.paypal.com' -> 'paypal.com'."""
    parts = host.split(".")
    last_two = ".".join(parts[-2:])
    if last_two in TWO_PART_ENDINGS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_ip_address(host):
    """True if the host is a number address like 192.168.1.5 instead of a name."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# URL checks. Each finding is (points, reason). More points = more risky.
# ---------------------------------------------------------------------------

def check_url(url):
    findings = []
    original = url.strip()
    scheme_given = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original))
    if not scheme_given:
        original = "http://" + original  # so urlparse can read it

    parsed = urlparse(original)
    try:
        host = (parsed.hostname or "").lower()
    except ValueError:
        host = ""

    if not host:
        return [(0, "Could not read a website address from this text.")]

    main_domain = get_main_domain(host)

    # An official brand site (e.g. accounts.google.com) is trusted.
    if main_domain in OFFICIAL_DOMAINS and "@" not in parsed.netloc:
        findings.append((0, f"This is an official website ({main_domain})."))
        if scheme_given and parsed.scheme != "https":
            findings.append((1, "Does not use HTTPS (no secure connection)."))
        return findings

    if is_ip_address(host):
        findings.append((3, f"Uses an IP address ({host}) instead of a website name."))

    if "@" in parsed.netloc:
        findings.append((3, "Contains '@' in the address, which can hide the real website."))

    # Only judge HTTPS when the link actually says http:// or https://
    if scheme_given and parsed.scheme != "https":
        findings.append((1, "Does not use HTTPS (no secure connection)."))

    if len(original) > 75:
        findings.append((1, f"Very long URL ({len(original)} characters), often used to hide the real address."))

    if host.count(".") >= 3 and not is_ip_address(host):
        findings.append((2, f"Has many subdomains ({host})."))

    if "-" in main_domain:
        findings.append((1, f"Hyphen in the domain name ({main_domain}), common in fake sites."))

    if host.startswith("xn--") or ".xn--" in host:
        findings.append((3, "Uses special characters (punycode) that can imitate real letters."))

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        findings.append((2, f"Uses a domain ending often linked to scams ({host.rsplit('.', 1)[-1]})."))

    if main_domain in URL_SHORTENERS or host in URL_SHORTENERS:
        findings.append((2, "Uses a link shortener, so the real destination is hidden."))

    # Brand impersonation: a brand name appears, but this is not the brand's real site.
    normalised_host = host.translate(LOOKALIKE_SWAPS)
    for brand, real_domains in BRANDS.items():
        if brand in normalised_host:
            if brand not in host:
                findings.append((4, f"Looks like '{brand}' using swapped characters, but it is not {brand}'s real site."))
            else:
                findings.append((3, f"Mentions '{brand}' but the real website is {main_domain}, not {real_domains[0]}."))
            break

    path_and_query = (parsed.path + "?" + parsed.query).lower()
    words_found = [w for w in SUSPICIOUS_URL_WORDS if w in path_and_query or w in host]
    if words_found:
        findings.append((1, f"Contains words often used in phishing links: {', '.join(words_found)}."))

    return findings


# ---------------------------------------------------------------------------
# Email text checks
# ---------------------------------------------------------------------------

def find_urls(text):
    """Find every link in a block of text."""
    return re.findall(r"(?:https?://|www\.)[^\s<>\"')]+", text)


def check_email(text):
    findings = []
    lower = text.lower()

    urgent = [p for p in URGENT_PHRASES if p in lower]
    if urgent:
        findings.append((2, f"Uses urgent or threatening language: {', '.join(urgent)}."))

    sensitive = [p for p in SENSITIVE_REQUESTS if re.search(r"\b" + re.escape(p) + r"\b", lower)]
    if sensitive:
        findings.append((3, f"Asks about sensitive information: {', '.join(sensitive)}. Real companies never ask for these by email."))

    prizes = [p for p in PRIZE_PHRASES if p in lower]
    if prizes:
        findings.append((2, f"Offers prizes or rewards: {', '.join(prizes)}."))

    greetings = [g for g in GENERIC_GREETINGS if g in lower]
    if greetings:
        findings.append((1, f"Uses a generic greeting ('{greetings[0]}') instead of your name."))

    # Check every link inside the email too
    for url in find_urls(text):
        for points, reason in check_url(url.rstrip(".,;:!")):
            findings.append((points, f"Link {url}: {reason}"))

    return findings


# ---------------------------------------------------------------------------
# Scoring and output
# ---------------------------------------------------------------------------

def risk_level(score):
    """Turn a score into 'high', 'medium' or 'low'."""
    if score >= HIGH_RISK_SCORE:
        return "high"
    if score >= MEDIUM_RISK_SCORE:
        return "medium"
    return "low"


RISK_MESSAGES = {
    "high": "HIGH RISK - very likely phishing. Do not click or reply.",
    "medium": "MEDIUM RISK - be careful and verify with the company directly.",
    "low": "LOW RISK - no strong warning signs found (still stay careful).",
}


def analyse(text):
    """Check a URL or email text and return the full result as a dictionary."""
    text = (text or "").strip()
    if not text:
        return {"kind": "empty", "score": 0, "level": "low",
                "message": "Nothing to check. Paste a URL or email text.", "findings": []}

    looks_like_single_url = " " not in text and "\n" not in text and ("." in text or "://" in text)
    kind = "url" if looks_like_single_url else "email"
    findings = check_url(text) if kind == "url" else check_email(text)
    score = sum(points for points, _ in findings)
    level = risk_level(score)
    return {"kind": kind, "score": score, "level": level,
            "message": RISK_MESSAGES[level], "findings": findings}


def print_report(text):
    result = analyse(text)
    print("\n" + "=" * 60)
    print(f"Risk score: {result['score']}")
    print(result["message"])
    if result["findings"]:
        print("\nWhy:")
        for points, reason in result["findings"]:
            print(f"  [+{points}] {reason}")
    print("=" * 60 + "\n")


def main():
    print("Phishing URL / Email Checker")
    print("Paste a URL or email text. Enter a blank line to check it. Type 'quit' to exit.\n")
    while True:
        lines = []
        while True:
            try:
                line = input("> " if not lines else "  ")
            except (EOFError, KeyboardInterrupt):
                # End of input (Ctrl+D / Ctrl+Z) or Ctrl+C: check what we have, then exit.
                if lines:
                    print_report("\n".join(lines))
                print("\nGoodbye!")
                return
            if line.strip().lower() == "quit" and not lines:
                return
            if line.strip() == "":
                break
            lines.append(line)
        if lines:
            print_report("\n".join(lines))


if __name__ == "__main__":
    main()
