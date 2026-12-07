# Phishing URL / Email Checker

A Python tool that checks a URL or an email message for common phishing warning signs and gives a risk score (Low / Medium / High) with the reasons. It works in the terminal and as a web page.

It only reads the text you give it and never opens the link, so it is safe to paste suspicious URLs.

![Screenshot of the web page](screenshot.png)

## What it checks

**URLs**
- IP address used instead of a website name
- `@` symbol hiding the real address
- `http://` instead of `https://`
- Very long URLs and many subdomains
- Hyphens and scam-linked domain endings (.xyz, .top, .tk ...)
- Link shorteners (bit.ly, tinyurl ...)
- Brand impersonation, including look-alike spellings (paypa1, g00gle)
- Punycode (letters that imitate real ones)
- Phishing words such as login, verify, update
- Official brand sites (e.g. accounts.google.com, sbi.co.in) are recognised as safe

**Email text**
- Urgent or threatening language
- Requests for passwords, OTPs, card or bank details
- Prize or reward offers
- Generic greetings ("Dear Customer")
- Every link inside the email, using the URL checks above

## How the score works

Each warning sign adds points (1 = small sign, 4 = strong sign). The total decides the level:

| Score | Level |
|-------|-------|
| 0 - 2 | Low |
| 3 - 5 | Medium |
| 6 or more | High |

## How to run

Requires Python 3.7 or newer (3.12 recommended).

```
pip install -r requirements.txt
```

**Web page**

```
python app.py
```

Open http://127.0.0.1:5000 in your browser, paste a URL or email, and click **Check**.

**Terminal**

```
python phishing_checker.py
```

Paste a URL or email text, then press Enter on a blank line to see the result. Type `quit` to exit.

**JSON API**

```
curl -X POST http://127.0.0.1:5000/api/check -H "Content-Type: application/json" -d "{\"text\": \"https://bit.ly/abc\"}"
```

## Tests

24 automated tests cover the checks, the web page and the API.

```
python -m pytest
```

## Project structure

```
phishing_checker.py   checks, scoring and the terminal version
app.py                Flask web page and JSON API
templates/index.html  the web page
static/style.css      page design
tests/                automated tests (pytest)
```

## Example

```
> http://paypa1-secure-login.xyz/verify

Risk score: 9
HIGH RISK - very likely phishing. Do not click or reply.

Why:
  [+1] Does not use HTTPS (no secure connection).
  [+1] Hyphen in the domain name (paypa1-secure-login.xyz), common in fake sites.
  [+2] Uses a domain ending often linked to scams (xyz).
  [+4] Looks like 'paypal' using swapped characters, but it is not paypal's real site.
  [+1] Contains words often used in phishing links: login, verify, secure.
```

## Limitations

- It uses fixed rules, so new tricks it has not been taught can get through.
- A real site whose name happens to contain a brand (for example "applebees.com") may be flagged.
- It does not check whether a domain is newly registered or on a blocklist.

## Planned improvements

- Check links against a public phishing blocklist
- Domain age check (new domains are riskier)
- AI explanation of the result in plain English

## Disclaimer

This is a learning project. It can miss phishing attempts and can flag safe ones. Always verify directly with the company before sharing personal information.
