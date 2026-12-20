"""Built-in dictionaries, mutation generator and credential pattern analysis."""

from __future__ import annotations

import re
from collections import Counter
from typing import Iterable

LEET_MAP = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7", "b": "8", "g": "9"})
YEAR_SUFFIXES = ("2024", "2025", "2026", "2023")
DIGIT_SUFFIXES = ("1", "12", "123", "1234", "007", "7")
SYMBOL_SUFFIXES = ("!", "!@#", ".")

TOP_50 = [
    "123456", "password", "123456789", "12345", "12345678", "qwerty", "abc123", "111111", "123123",
    "1234567", "iloveyou", "000000", "instagram", "letmein", "welcome", "monkey", "dragon", "football",
    "princess", "sunshine", "master", "shadow", "superman", "michael", "654321", "666666", "qwerty123",
    "1q2w3e4r", "photos", "insta", "insta123", "instagirl", "loveinsta", "password1", "passw0rd",
    "admin123", "user123", "1234", "1234567890", "7777777", "555555", "sunset", "travel", "freedom",
    "whatever", "trustno1", "starwars", "hello123", "welcome1", "lovers",
]

INSTAGRAM_STYLE = [
    "insta", "insta2024", "insta_love", "instagirl", "instaboy", "insta.photo", "photo123", "photolover",
    "lens", "lenslife", "snapshot", "snap2024", "wanderlust", "travelgram", "travel2024", "sunset_lover",
    "artist", "creative", "creator", "storymaker", "reels", "reels2025", "selfie", "selfiequeen",
    "fashion", "fashionista", "style", "style2024", "makeup", "model", "fitness", "gymlife", "foodie",
    "foodblog", "coffee", "coffee_lover", "music", "musiclover", "dance", "dancer", "photography",
    "captures", "moments", "memories",
]

BREACH_2026 = [
    "maya2024", "maya.captures", "ravi2024", "ravi_photos", "lens.of.ravi", "arjun123", "arjun_insta",
    "priya2025", "priya_love", "sara2024", "sara_insta", "kiran123", "dev2024", "neha2025", "rohan_insta",
    "ananya2024", "vikram123", "isha2024", "kabir_insta", "meera2025", "tara_insta", "zen_photos",
    "mira_insta", "aria2024", "noah_insta", "liam_photos", "zoe2025", "emma_insta", "olivia2024",
    "ava_insta", "mia_love", "lucas123", "ethan_insta", "mason2024", "logan_photos", "ella2025",
    "chloe_insta", "sofia_insta", "ruby2024", "jade_insta", "summer2024", "winter2025", "spring2025",
    "autumn2024", "blossom123", "ocean_love", "river2024", "moon_insta", "starlight2024", "sky2025",
    "cloud123", "rain2024", "fire2025", "dreamer123", "wanderer2024", "explorer2025", "adventure",
    "citylights", "nightowl", "goldenhour2024", "bluehour", "namaste123", "mumbai2024", "delhi2025",
    "tokyo2025", "paris2024", "london2025", "seoul2025", "bali2024", "goa2025", "rome2024",
    "berlin2025", "sydney2024", "toronto2025", "newyork123", "roadtrip2025",
]

USERNAME_WORDS = [
    "admin", "administrator", "support", "help", "instagram", "insta", "insta.official", "security",
    "team", "official", "contact", "info", "hr", "careers", "press", "media", "partners", "billing",
    "abuse", "root", "test", "demo", "user", "guest", "moderator", "staff", "hello", "mail",
    "webmaster", "no-reply", "helpdesk", "accounts", "verify", "reels", "creators", "business",
]

BUILTIN_DICTIONARIES = [
    {
        "name": "Top 50 - Simulated Leak",
        "kind": "password",
        "description": "The 50 most common passwords recorded in simulated breach data. High-value first guesses.",
        "source": "simulated breach corpus (2026)",
        "words": TOP_50,
    },
    {
        "name": "Instagram-Style Passwords",
        "kind": "password",
        "description": "Photo, travel and lifestyle themed passwords that fit the target user base.",
        "source": "pattern-derived",
        "words": INSTAGRAM_STYLE,
    },
    {
        "name": "Breach Corpus 2026 (Simulated)",
        "kind": "password",
        "description": "Username-derived passwords from a simulated credential dump. Feeds stuffing and pattern strategies.",
        "source": "simulated credential dump #2026-04",
        "words": BREACH_2026,
    },
    {
        "name": "Common Usernames (Enumeration)",
        "kind": "username",
        "description": "Usernames that usually do not exist. Used to probe account enumeration behaviour.",
        "source": "synthetic",
        "words": USERNAME_WORDS,
    },
]

ALL_WEAK_WORDS = set(TOP_50) | set(INSTAGRAM_STYLE) | set(BREACH_2026)


def leet(word: str) -> str:
    return word.lower().translate(LEET_MAP)


def mutate_word(word: str) -> list[tuple[str, str]]:
    """Return an ordered, de-duplicated list of (candidate, pattern_label) mutations for one word."""
    w = (word or "").strip()
    if not w:
        return []
    seen: set[str] = set()
    out: list[tuple[str, str]] = []

    def add(value: str, label: str) -> None:
        if value and value not in seen:
            seen.add(value)
            out.append((value, label))

    add(w, "original")
    cap = (w[:1].upper() + w[1:].lower()) if w.isalpha() and w.islower() else (w[:1].upper() + w[1:])
    add(cap, "capitalize")
    if w.isalpha():
        add(w.upper(), "uppercase")
    low_leet = leet(w)
    add(low_leet, "leet")
    for s in DIGIT_SUFFIXES:
        add(w + s, "suffix_digits")
    for s in YEAR_SUFFIXES:
        add(w + s, "suffix_year")
    for s in SYMBOL_SUFFIXES:
        add(w + s, "suffix_symbol")
    for s in ("1", "123", "2024", "!"):
        add(cap + s, "capitalize+suffix")
    for s in ("1", "123", "2024", "!"):
        add(low_leet + s, "leet+suffix")
    return out


def analyze_patterns(words: Iterable[str]) -> dict:
    """Compute credential-pattern statistics for a list of passwords."""
    uniq: list[str] = []
    for w in words:
        w = (w or "").strip()
        if w and w not in uniq:
            uniq.append(w)
    total = len(uniq)
    if total == 0:
        return {"total": 0}
    lengths = [len(w) for w in uniq]

    def ratio(pred) -> float:
        return round(sum(1 for w in uniq if pred(w)) / total, 3)

    suffix_counts: Counter[str] = Counter()
    for w in uniq:
        m = re.search(r"(\d+)$", w)
        if m:
            suffix_counts["digits:" + m.group(1)] += 1
        elif w[-1:] in "!@#.$":
            suffix_counts["symbol:" + w[-1]] += 1
        else:
            suffix_counts["none"] += 1
    case_counts: Counter[str] = Counter()
    for w in uniq:
        if w.islower():
            case_counts["lower"] += 1
        elif w.isupper():
            case_counts["upper"] += 1
        elif w[:1].isupper() and w[1:].islower():
            case_counts["title"] += 1
        else:
            case_counts["mixed"] += 1
    hist: Counter[str] = Counter()
    for n in lengths:
        if n <= 5:
            hist["1-5"] += 1
        elif n <= 7:
            hist["6-7"] += 1
        elif n <= 9:
            hist["8-9"] += 1
        elif n <= 11:
            hist["10-11"] += 1
        else:
            hist["12+"] += 1
    return {
        "total": total,
        "avg_length": round(sum(lengths) / total, 2),
        "min_length": min(lengths),
        "max_length": max(lengths),
        "digit_ratio": ratio(lambda w: any(c.isdigit() for c in w)),
        "upper_ratio": ratio(lambda w: any(c.isupper() for c in w)),
        "symbol_ratio": ratio(lambda w: any(not c.isalnum() for c in w)),
        "trailing_digit_ratio": ratio(lambda w: w[-1:].isdigit()),
        "year_suffix_ratio": ratio(lambda w: bool(re.search(r"(19|20)\d{2}$", w))),
        "case_distribution": dict(case_counts),
        "suffix_distribution": dict(suffix_counts.most_common(8)),
        "length_histogram": {k: hist.get(k, 0) for k in ["1-5", "6-7", "8-9", "10-11", "12+"]},
        "sample": uniq[:8],
    }
