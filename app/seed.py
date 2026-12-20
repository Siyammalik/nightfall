"""Seed data: built-in dictionaries, synthetic Instagram-style accounts and lab config."""

from __future__ import annotations

import time

from sqlalchemy.orm import Session

from .dictionaries import ALL_WEAK_WORDS, BUILTIN_DICTIONARIES
from .lab import get_lab_settings
from .models import Account, Dictionary
from .passwords import classify_password, hash_password

# (username, display_name, category, password, mfa_enabled, password_source, forced_class)
# Every account is fictional and exists only in this local lab.
SYNTHETIC_ACCOUNTS: list[tuple[str, str, str, str, bool, str, str | None]] = [
    ("aarav.shoots", "Aarav Kapoor", "photography", "123456", False, "breach corpus #4412", "weak"),
    ("alex.rider", "Alex Dsouza", "travel", "qwerty", False, "breach corpus #4412", "weak"),
    ("ananya.dance", "Ananya Ghosh", "dance", "password", False, "breach corpus #4412", "weak"),
    ("arjun.edits", "Arjun Rao", "creator", "abc123", False, "breach corpus #4412", "weak"),
    ("dev.fitness", "Dev Malhotra", "fitness", "GymLife#99", True, "unique", "strong"),
    ("emma.plants", "Emma George", "lifestyle", "iloveyou", False, "dictionary match", "weak"),
    ("ishita.art", "Ishita Das", "art", "ishita_art", False, "pattern mutation", "medium"),
    ("ivy.beats", "Ivy Rose", "music", "Ivy!Beats#27", True, "unique", "strong"),
    ("kabir.lens", "Kabir Verma", "photography", "kabir!2025", True, "pattern mutation", "medium"),
    ("kira.paints", "Kira Nambiar", "art", "Kira_Paints9", True, "pattern mutation", "medium"),
    ("lens.of.ravi", "Ravi Menon", "photography", "R@vi!lens#92", True, "unique", "strong"),
    ("maya.captures", "Maya Sen", "creator", "sunset2024", False, "pattern mutation", "weak"),
    ("meera.music", "Meera Pillai", "music", "musiclover", False, "dictionary match", "weak"),
    ("mira.bakes", "Mira Fernandes", "food", "sunshine1", False, "pattern mutation", "weak"),
    ("neha.sketch", "Neha Bose", "art", "Sk3tch!Neha#55", True, "unique", "strong"),
    ("nikhil.travels", "Nikhil Prasad", "travel", "travel2024", False, "pattern mutation", "weak"),
    ("noah.frames", "Noah Thomas", "creator", "n0ah_frames", False, "pattern mutation", "medium"),
    ("priya.glows", "Priya Nair", "beauty", "Priya@2024", True, "pattern mutation", "medium"),
    ("rehan.food", "Rehan Ali", "food", "foodie123", False, "pattern mutation", "weak"),
    ("rohan.runs", "Rohan Gupta", "fitness", "rohan2025", False, "pattern mutation", "weak"),
    ("sara.eats", "Sara Iyer", "food", "sara123", False, "pattern mutation", "weak"),
    ("tara.style", "Tara Joshi", "fashion", "Tara@style21", True, "pattern mutation", "medium"),
    ("the.travel.gram", "Kabir Shah", "travel", "wanderlust", False, "dictionary match", "weak"),
    ("vikram.codes", "Vikram Shetty", "tech", "V1kr@m#Dev", True, "unique", "strong"),
    ("zen.photowalks", "Zen Mathew", "photography", "zen_photos", False, "pattern mutation", "medium"),
    ("zoya.frames", "Zoya Khan", "creator", "zoya_insta", False, "pattern mutation", "medium"),
]

BIO_BY_CATEGORY = {
    "photography": "Street and golden-hour photography. Shot on film.",
    "travel": "Slow travel, long walks, new places.",
    "creator": "Daily stories and reels. Sharing what I build.",
    "fitness": "Strength training and mobility routines.",
    "food": "Home cooking, local food and recipes.",
    "art": "Sketches, paints and creative experiments.",
    "music": "Beats, loops and live sessions.",
    "dance": "Choreography and movement studies.",
    "fashion": "Outfits, styling and thrift finds.",
    "beauty": "Skincare notes and makeup looks.",
    "lifestyle": "Plants, slow mornings and small habits.",
    "tech": "Building software and writing about it.",
}


def _phone_for(username: str) -> str:
    value = sum(ord(c) for c in username) % 100
    return f"+91-98•••••{value:02d}"


def _email_for(username: str) -> str:
    return f"{username.replace('.', '_')}@lab.example"


def seed_all(db: Session) -> None:
    """Insert built-in dictionaries and synthetic accounts if the database is empty."""
    if db.query(Dictionary).count() == 0:
        base_time = time.time() - 86400 * 7
        for offset, item in enumerate(BUILTIN_DICTIONARIES):
            db.add(Dictionary(
                name=item["name"],
                kind=item["kind"],
                description=item["description"],
                source=item["source"],
                words=list(item["words"]),
                builtin=True,
                created_at=base_time + offset,
            ))
        db.commit()

    if db.query(Account).count() == 0:
        base_time = time.time() - 86400 * 30
        for offset, (username, display_name, category, password, mfa, source, forced_class) in enumerate(SYNTHETIC_ACCOUNTS):
            pw_hash, salt = hash_password(password)
            db.add(Account(
                username=username,
                display_name=display_name,
                email=_email_for(username),
                phone=_phone_for(username),
                category=category,
                bio=BIO_BY_CATEGORY.get(category, ""),
                password_hash=pw_hash,
                password_salt=salt,
                password_class=forced_class or classify_password(password, ALL_WEAK_WORDS),
                password_source=source,
                mfa_enabled=mfa,
                mfa_method="totp" if mfa else "",
                created_at=base_time + offset * 3600,
            ))
        db.commit()

    # also makes sure the single lab config row exists
    get_lab_settings(db)
