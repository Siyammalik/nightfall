"""Attack candidate generators and campaign strategies."""

from __future__ import annotations

import random
import re
from dataclasses import dataclass

from sqlalchemy.orm import Session

from .dictionaries import leet, mutate_word
from .models import Account, Dictionary

TARGET_MODES = ["all", "list", "username_dictionary"]

STRATEGY_INFO = [
    {
        "id": "dictionary",
        "name": "Dictionary Attack",
        "description": "Tries each password candidate against every target, one candidate at a time, with optional pattern mutations.",
        "uses_password_source": True,
    },
    {
        "id": "spraying",
        "name": "Password Spraying",
        "description": "Tries the top few passwords across all targets. Few attempts per account to stay under lockout thresholds.",
        "uses_password_source": True,
    },
    {
        "id": "stuffing",
        "name": "Credential Stuffing",
        "description": "Replays simulated leaked username/password pairs: username-derived variants plus assigned breach-corpus passwords.",
        "uses_password_source": True,
    },
    {
        "id": "pattern",
        "name": "Credential Pattern Analysis",
        "description": "Derives candidates from username patterns (leet, years, digit suffixes, token combinations) and reports pattern statistics.",
        "uses_password_source": False,
    },
    {
        "id": "hybrid",
        "name": "Hybrid Campaign",
        "description": "Spray top passwords first, then run a dictionary pass with mutations, then username pattern candidates.",
        "uses_password_source": True,
    },
    {
        "id": "enumeration",
        "name": "Account Enumeration",
        "description": "Sends one probe per username, mixing real accounts with non-existent names, to compare messages and timing.",
        "uses_password_source": False,
    },
]

STRATEGY_IDS = [s["id"] for s in STRATEGY_INFO]
ENUMERATION_PASSWORD = "Nightfall!2026"


@dataclass
class Candidate:
    username: str
    password: str
    stage: str
    candidate_source: str
    pattern: str

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "password": self.password,
            "stage": self.stage,
            "candidate_source": self.candidate_source,
            "pattern": self.pattern,
        }


class _Builder:
    def __init__(self, limit: int) -> None:
        self.limit = max(1, int(limit))
        self.items: list[Candidate] = []

    @property
    def full(self) -> bool:
        return len(self.items) >= self.limit

    def add(self, candidate: Candidate) -> None:
        if not self.full:
            self.items.append(candidate)


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def resolve_password_words(db: Session, cfg: dict) -> list[str]:
    """Password word list for a campaign: custom entries first, then the chosen dictionary."""
    words: list[str] = []
    dict_id = cfg.get("dictionary_id")
    if dict_id is not None:
        dictionary = db.get(Dictionary, int(dict_id))
        if dictionary is not None and dictionary.kind == "password":
            words.extend(str(w) for w in (dictionary.words or []))
    custom = [str(w).strip() for w in (cfg.get("custom_passwords") or []) if str(w).strip()]
    if custom:
        words = custom + words
    words = [w.strip() for w in words if w and w.strip()]
    return _dedupe(words)


def _username_dictionary_words(db: Session, cfg: dict) -> list[str]:
    dict_id = cfg.get("username_dictionary_id")
    dictionary = db.get(Dictionary, int(dict_id)) if dict_id is not None else None
    if dictionary is None:
        dictionary = (
            db.query(Dictionary)
            .filter(Dictionary.kind == "username")
            .order_by(Dictionary.id.asc())
            .first()
        )
    if dictionary is None:
        return []
    return _dedupe([str(w).strip().lower() for w in (dictionary.words or []) if str(w).strip()])


def _account_usernames(db: Session) -> list[str]:
    rows = db.query(Account.username).filter(Account.is_active == True).all()  # noqa: E712
    return sorted({str(r[0]).lower() for r in rows})


def resolve_targets(db: Session, cfg: dict) -> list[str]:
    mode = cfg.get("target_mode") or "all"
    if mode == "list":
        users = [str(u).strip().lower() for u in (cfg.get("usernames") or []) if str(u).strip()]
        return _dedupe(users)
    if mode == "username_dictionary":
        return _username_dictionary_words(db, cfg)
    return _account_usernames(db)


def _enumeration_targets(db: Session, cfg: dict) -> list[str]:
    """Mix of real accounts, non-existent usernames and explicit targets for enumeration probes.

    Real accounts and decoy names are interleaved so both groups are probed early.
    """
    explicit = []
    if cfg.get("target_mode") == "list":
        explicit = [str(u).strip().lower() for u in (cfg.get("usernames") or []) if str(u).strip()]
    accounts = _account_usernames(db)
    decoys = [u for u in _username_dictionary_words(db, cfg) if u not in accounts]
    interleaved: list[str] = []
    for i in range(max(len(accounts), len(decoys))):
        if i < len(accounts):
            interleaved.append(accounts[i])
        if i < len(decoys):
            interleaved.append(decoys[i])
    return _dedupe(explicit + interleaved)


def username_pattern_candidates(username: str, limit: int = 48) -> list[tuple[str, str]]:
    """Candidate passwords derived from the shape of a username."""
    raw = (username or "").lower().strip()
    tokens = [t for t in re.split(r"[._\-0-9]+", raw) if t]
    compact = "".join(tokens) or raw.replace(".", "")
    first = tokens[0] if tokens else raw
    last = tokens[-1] if tokens else raw

    bases: list[str] = []
    # token-level bases (first name, last name) are the most likely passwords, so they come first
    candidates = [first, last, compact, raw]
    if len(tokens) > 1:
        candidates.append(first + last)
        candidates.append(last + first)
    for b in candidates:
        if b and b not in bases:
            bases.append(b)

    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(value: str, label: str) -> None:
        if value and value not in seen and len(value) >= 4:
            seen.add(value)
            out.append((value, label))

    for b in bases:
        add(b, "username_base")
        for year in ("2024", "2025", "2026"):
            add(b + year, "username+year")
        for suffix in ("1", "123", "12"):
            add(b + suffix, "username+digits")
        add(b + "!", "username+symbol")
        for year in ("2024", "2025", "2026"):
            add(b + "!" + year, "username+symbol+year")
        add(leet(b), "username_leet")
        add(b + "123!", "username+digits+symbol")
        add(b.capitalize() + "1", "username+capitalize")
    if len(tokens) > 1:
        add(tokens[0] + "_" + tokens[1], "username_tokens")
        add(tokens[0] + "." + tokens[1], "username_tokens")
        add(tokens[0] + tokens[1] + "1", "username_tokens")
        add(tokens[-1] + "_" + tokens[0], "username_tokens")
    return out[:limit]


def _add_spray(builder: _Builder, targets: list[str], words: list[str], spray_count: int) -> None:
    top = words[: max(1, int(spray_count))]
    for password in top:
        for username in targets:
            if builder.full:
                return
            builder.add(Candidate(username, password, "spray", "spray", "top_word"))


def _add_dictionary(builder: _Builder, targets: list[str], words: list[str], mutations: bool) -> None:
    candidates: list[tuple[str, str, str]] = [(w, "dictionary", "original") for w in words]
    if mutations:
        for w in words:
            for value, pattern in mutate_word(w):
                if pattern != "original":
                    candidates.append((value, "dictionary+mutation", pattern))
    for password, source, pattern in candidates:
        for username in targets:
            if builder.full:
                return
            builder.add(Candidate(username, password, "dictionary", source, pattern))


def _add_depth_rounds(
    builder: _Builder,
    targets: list[str],
    per_user: dict[str, list[tuple[str, str, str]]],
    stage: str,
) -> None:
    """Round-robin over candidate depth: every user gets candidate #0, then #1, and so on."""
    if not targets:
        return
    depth = 0
    longest = max((len(v) for v in per_user.values()), default=0)
    while depth < longest and not builder.full:
        for username in targets:
            items = per_user.get(username) or []
            if depth < len(items):
                password, source, pattern = items[depth]
                if builder.full:
                    return
                builder.add(Candidate(username, password, stage, source, pattern))
        depth += 1


def _username_lists(targets: list[str], limit: int = 30) -> dict[str, list[tuple[str, str, str]]]:
    out: dict[str, list[tuple[str, str, str]]] = {}
    for username in targets:
        out[username] = [
            (pw, "username_pattern", pat) for pw, pat in username_pattern_candidates(username, limit=limit)
        ]
    return out


def _add_pattern(builder: _Builder, targets: list[str]) -> None:
    _add_depth_rounds(builder, targets, _username_lists(targets, limit=30), "pattern")


def _add_stuffing(builder: _Builder, targets: list[str], words: list[str], rng: random.Random) -> None:
    per_user: dict[str, list[tuple[str, str, str]]] = {}
    for username in targets:
        items: list[tuple[str, str, str]] = [
            (pw, "username_pattern", pat) for pw, pat in username_pattern_candidates(username, limit=8)
        ]
        used = {pw for pw, _, _ in items}
        assigned: list[str] = []
        tries = 0
        while len(assigned) < 3 and tries < 20 and words:
            tries += 1
            word = words[rng.randrange(len(words))]
            if word not in used and word not in assigned:
                assigned.append(word)
        for word in assigned:
            items.append((word, "breach_corpus", "leaked_pair"))
            # a mutated form of the leaked password, as seen in real dumps
            for value, pattern in mutate_word(word):
                if pattern == "suffix_year" and value not in used and value not in assigned:
                    items.append((value, "breach_corpus", "leaked_pair+" + pattern))
                    break
        per_user[username] = items
    _add_depth_rounds(builder, targets, per_user, "stuffing")


def build_plan(db: Session, strategy: str, cfg: dict) -> list[Candidate]:
    """Build the ordered list of candidates for a campaign. Deterministic for a given seed."""
    strategy = (strategy or "dictionary").lower()
    limit = max(1, int(cfg.get("max_attempts") or 250))
    builder = _Builder(limit)

    if strategy == "enumeration":
        password = str(cfg.get("enumeration_password") or ENUMERATION_PASSWORD)
        for username in _enumeration_targets(db, cfg):
            if builder.full:
                break
            builder.add(Candidate(username, password, "enumeration", "username_probe", "existence_probe"))
        return builder.items

    targets = resolve_targets(db, cfg)
    words = resolve_password_words(db, cfg)
    if not targets:
        return []
    if strategy in ("dictionary", "spraying", "stuffing", "hybrid") and not words:
        return []
    rng = random.Random(int(cfg.get("seed") or 0))
    mutations = bool(cfg.get("mutations", True))
    spray_count = int(cfg.get("spray_count") or 3)

    if strategy == "dictionary":
        _add_dictionary(builder, targets, words, mutations)
    elif strategy == "spraying":
        _add_spray(builder, targets, words, spray_count)
    elif strategy == "pattern":
        _add_pattern(builder, targets)
    elif strategy == "stuffing":
        _add_stuffing(builder, targets, words, rng)
    elif strategy == "hybrid":
        _add_spray(builder, targets, words, min(2, spray_count))
        _add_dictionary(builder, targets, words, mutations)
        _add_pattern(builder, targets)
    return builder.items
