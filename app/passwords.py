"""Password hashing and strength classification helpers (lab only)."""

from __future__ import annotations

import hashlib
import hmac
import secrets

PBKDF2_ITERATIONS = 20_000


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Return (hash_hex, salt_hex) using PBKDF2-HMAC-SHA256."""
    salt = salt or secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS)
    return digest.hex(), salt


def verify_password(password: str, password_hash: str, salt: str) -> bool:
    if not password_hash or not salt:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS)
    return hmac.compare_digest(digest.hex(), password_hash)


def classify_password(password: str, weak_words: set[str] | list[str]) -> str:
    """Very small heuristic used to label synthetic credentials as weak/medium/strong."""
    low = (password or "").lower()
    weak = {w.lower() for w in weak_words if w}
    stripped = low.rstrip("0123456789!_@#.")
    if low in weak or stripped in weak:
        return "weak"
    for w in weak:
        if len(w) >= 4 and (low.startswith(w) or low.endswith(w)):
            return "weak"
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    if len(password) >= 12 and has_upper and has_lower and has_digit and has_symbol:
        return "strong"
    if len(password) >= 9 and has_lower and (has_digit or has_symbol or has_upper):
        return "medium"
    return "weak"
