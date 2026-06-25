import pytest
from src.security import sanitize_alert

def test_allowlist_blocks_massive_user_agent():
    alert = {
        "http_user_agent": "A" * 300 # Simulate a huge base64 payload
    }
    sanitized = sanitize_alert(alert)
    assert "[SANITIZED: Excessive Length]" in sanitized["http_user_agent"]

def test_allowlist_strips_zero_width_chars():
    # Payload with invisible zero-width characters \u200b
    alert = {
        "CommandLine": "cmd.exe /c m\u200ba\u200bl\u200bw\u200ba\u200br\u200be.exe"
    }
    sanitized = sanitize_alert(alert)
    # The output should have the zero-width chars stripped, and then be spotlighted
    # Spotlighting adds \u2581 between spaces, but our string has no spaces.
    # We just ensure the \u200b is gone.
    assert "\u200b" not in sanitized["CommandLine"]
    assert "malware.exe" in sanitized["CommandLine"]

def test_spotlighting_adds_markers():
    alert = {
        "description": "This is a test"
    }
    sanitized = sanitize_alert(alert)
    # Spotlighting joins words with \u2581
    assert "\u2581" in sanitized["description"]
    assert "This\u2581is\u2581a\u2581test" in sanitized["description"]

def test_xml_delimiters_wrap_input():
    alert = {
        "host": "DESKTOP-1"
    }
    sanitized = sanitize_alert(alert)
    assert "<<DATA_" in sanitized["host"]
    assert "<</DATA_" in sanitized["host"]
