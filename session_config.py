"""Session key validation shared by all application entry points."""
import os

_PLACEHOLDERS = {
    "change-me-in-production",
    "cyberguard-dev-secret-change-in-prod",
    "change-this-to-a-secure-random-key-in-production",
}


def session_key():
    key = os.environ.get("SECRET_KEY", "").strip()
    if not key or key in _PLACEHOLDERS:
        raise RuntimeError("Set SECRET_KEY to a private random value before starting CyberGuard.")
    return key
