"""
Web page for the Phishing URL / Email Checker, built with Flask.

Run:  python app.py
Then open http://127.0.0.1:5000 in your browser.

The page sends the pasted text to the same analyse() function the
terminal version uses. Nothing is saved and no link is ever opened.
"""

from flask import Flask, jsonify, render_template, request

from phishing_checker import analyse

app = Flask(__name__)

# Refuse very large inputs so nobody can slow the server down.
MAX_INPUT_CHARS = 20_000

EXAMPLES = [
    "http://paypa1-secure-login.xyz/verify",
    "https://accounts.google.com/signin",
    "Dear Customer, unusual activity was found on your account. "
    "Verify your account within 24 hours and share your OTP: http://sbi-kyc-update.xyz/login",
]


@app.route("/", methods=["GET", "POST"])
def home():
    text = ""
    result = None
    error = None
    if request.method == "POST":
        text = request.form.get("text", "")
        if len(text) > MAX_INPUT_CHARS:
            error = f"That is too long. Please paste less than {MAX_INPUT_CHARS:,} characters."
        else:
            result = analyse(text)
    return render_template("index.html", text=text, result=result, error=error, examples=EXAMPLES)


@app.route("/api/check", methods=["POST"])
def api_check():
    """Same check as the page, but returns JSON. Send {"text": "..."}."""
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    if not isinstance(text, str):
        return jsonify({"error": "'text' must be a string."}), 400
    if len(text) > MAX_INPUT_CHARS:
        return jsonify({"error": "Input too long."}), 413
    result = analyse(text)
    result["findings"] = [{"points": p, "reason": r} for p, r in result["findings"]]
    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=False)
