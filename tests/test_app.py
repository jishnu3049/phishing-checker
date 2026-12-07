"""Tests for the Flask web page and JSON API."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app  # noqa: E402

client = app.test_client()


def test_home_page_loads():
    response = client.get("/")
    assert response.status_code == 200
    assert b"Phishing URL / Email Checker" in response.data


def test_form_shows_high_risk():
    response = client.post("/", data={"text": "http://paypa1-secure-login.xyz/verify"})
    assert response.status_code == 200
    assert b"HIGH RISK" in response.data


def test_html_in_input_is_escaped():
    # Pasted text must never run as code on the page.
    response = client.post("/", data={"text": "<script>alert(1)</script>"})
    assert b"<script>alert(1)</script>" not in response.data


def test_too_long_input_rejected():
    response = client.post("/", data={"text": "a" * 20_001})
    assert b"too long" in response.data


def test_api_returns_json():
    response = client.post("/api/check", json={"text": "https://bit.ly/abc"})
    data = response.get_json()
    assert response.status_code == 200
    assert data["kind"] == "url"
    assert any("shortener" in f["reason"] for f in data["findings"])


def test_api_rejects_non_string():
    response = client.post("/api/check", json={"text": 123})
    assert response.status_code == 400
