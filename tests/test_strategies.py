"""Unit tests for dictionaries, mutation generation, pattern analysis and plan building."""

from __future__ import annotations

import pytest

from app import strategies
from app.database import SessionLocal
from app.dictionaries import analyze_patterns, mutate_word
from app.models import Dictionary
from app.strategies import build_plan, username_pattern_candidates


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def test_mutations_cover_common_patterns_and_are_unique():
    variants = mutate_word("password")
    values = [v for v, _ in variants]
    labels = {v: lab for v, lab in variants}
    assert len(values) == len(set(values))
    assert labels["password"] == "original"
    assert labels["Password"] == "capitalize"
    assert labels["PASSWORD"] == "uppercase"
    assert labels["p455w0rd"] == "leet"
    assert labels["password123"] == "suffix_digits"
    assert labels["password2025"] == "suffix_year"
    assert labels["password!"] == "suffix_symbol"
    assert "p455w0rd2024" in values


def test_mutations_handle_digits_only_words():
    variants = mutate_word("123456")
    values = [v for v, _ in variants]
    assert values[0] == "123456"
    assert "123456789" not in values
    assert "1234562024" in values
    assert len(values) == len(set(values))


def test_mutate_empty_word():
    assert mutate_word("") == []
    assert mutate_word("   ") == []


def test_analyze_patterns_statistics():
    words = ["password", "password1", "sunset2024", "abc123", "Hello!", "UNIQUEWORD"]
    stats = analyze_patterns(words)
    assert stats["total"] == 6
    assert stats["min_length"] == 6
    assert stats["max_length"] == 10
    assert stats["avg_length"] == round((8 + 9 + 10 + 6 + 6 + 10) / 6, 2)
    assert stats["trailing_digit_ratio"] == round(3 / 6, 3)  # password1, sunset2024, abc123
    assert stats["year_suffix_ratio"] == round(1 / 6, 3)
    assert stats["symbol_ratio"] == round(1 / 6, 3)
    assert stats["digit_ratio"] == round(3 / 6, 3)
    assert stats["length_histogram"]["8-9"] == 2  # password, password1
    assert stats["length_histogram"]["6-7"] == 2  # abc123, Hello!
    assert stats["case_distribution"]["upper"] == 1
    assert stats["suffix_distribution"]["digits:1"] == 1


def test_analyze_patterns_empty():
    assert analyze_patterns([]) == {"total": 0}
    assert analyze_patterns(["", "  "]) == {"total": 0}


def test_username_pattern_candidates_include_realistic_guesses():
    rohan = [pw for pw, _ in username_pattern_candidates("rohan.runs")]
    assert "rohan" in rohan
    assert "rohan2025" in rohan
    assert "rohan123" in rohan
    assert rohan.index("rohan") < rohan.index("rohan.runs")

    kabir = [pw for pw, _ in username_pattern_candidates("kabir.lens")]
    assert "kabir!2025" in kabir
    assert "kabirlens" in kabir

    leet_variants = username_pattern_candidates("lens.of.ravi")
    assert any(label == "username_leet" for _, label in leet_variants)


def test_dictionary_plan_is_round_robin(db):
    cfg = {
        "custom_passwords": ["alpha", "beta"],
        "mutations": False,
        "target_mode": "list",
        "usernames": ["user.one", "user.two"],
        "max_attempts": 4,
        "seed": 1,
    }
    plan = build_plan(db, "dictionary", cfg)
    assert [(c.username, c.password) for c in plan] == [
        ("user.one", "alpha"),
        ("user.two", "alpha"),
        ("user.one", "beta"),
        ("user.two", "beta"),
    ]
    assert all(c.stage == "dictionary" and c.candidate_source == "dictionary" for c in plan)


def test_dictionary_plan_adds_mutations_after_originals(db):
    cfg = {
        "custom_passwords": ["sunset"],
        "mutations": True,
        "target_mode": "list",
        "usernames": ["u1"],
        "max_attempts": 50,
        "seed": 1,
    }
    plan = build_plan(db, "dictionary", cfg)
    passwords = [c.password for c in plan]
    assert passwords[0] == "sunset"
    assert "sunset2025" in passwords
    assert "sunset!" in passwords
    mutated = [c for c in plan if c.candidate_source == "dictionary+mutation"]
    assert mutated and all(c.pattern != "original" for c in mutated)


def test_spraying_plan_uses_top_words_across_all_targets(db):
    cfg = {
        "custom_passwords": ["one", "two", "three", "four"],
        "spray_count": 2,
        "target_mode": "list",
        "usernames": ["a", "b", "c"],
        "max_attempts": 100,
        "seed": 1,
    }
    plan = build_plan(db, "spraying", cfg)
    assert len(plan) == 6
    assert [(c.username, c.password) for c in plan[:3]] == [("a", "one"), ("b", "one"), ("c", "one")]
    assert [(c.username, c.password) for c in plan[3:]] == [("a", "two"), ("b", "two"), ("c", "two")]
    assert all(c.stage == "spray" for c in plan)


def test_max_attempts_caps_the_plan(db):
    cfg = {
        "custom_passwords": ["sunset", "travel"],
        "mutations": True,
        "target_mode": "list",
        "usernames": ["a", "b", "c"],
        "max_attempts": 7,
        "seed": 1,
    }
    plan = build_plan(db, "dictionary", cfg)
    assert len(plan) == 7


def test_pattern_strategy_is_deterministic(db):
    cfg = {"target_mode": "list", "usernames": ["rohan.runs", "kabir.lens"], "max_attempts": 40, "seed": 99}
    first = build_plan(db, "pattern", cfg)
    second = build_plan(db, "pattern", cfg)
    assert [c.to_dict() for c in first] == [c.to_dict() for c in second]
    pairs = {(c.username, c.password) for c in first}
    assert ("rohan.runs", "rohan2025") in pairs
    assert ("kabir.lens", "kabir!2025") in pairs
    assert all(c.stage == "pattern" for c in first)


def test_stuffing_strategy_uses_seed_and_breach_words(db):
    dictionary = db.query(Dictionary).filter(Dictionary.name.like("Breach Corpus%")).first()
    cfg = {"dictionary_id": dictionary.id, "target_mode": "list", "usernames": ["rohan.runs", "kabir.lens"], "max_attempts": 60, "seed": 4242}
    first = build_plan(db, "stuffing", cfg)
    second = build_plan(db, "stuffing", cfg)
    assert [c.to_dict() for c in first] == [c.to_dict() for c in second]
    assert any(c.candidate_source == "breach_corpus" for c in first)
    assert any(c.candidate_source == "username_pattern" for c in first)
    other = build_plan(db, "stuffing", {**cfg, "seed": 777})
    breach_first = [c.password for c in first if c.candidate_source == "breach_corpus"]
    breach_other = [c.password for c in other if c.candidate_source == "breach_corpus"]
    assert breach_first != breach_other  # the seed drives breach-pair assignment


def test_hybrid_plan_mixes_stages(db):
    cfg = {
        "custom_passwords": ["123456", "password", "wanderlust"],
        "mutations": True,
        "target_mode": "list",
        "usernames": ["maya.captures", "rohan.runs"],
        "max_attempts": 400,
        "seed": 7,
    }
    plan = build_plan(db, "hybrid", cfg)
    stages = [c.stage for c in plan]
    assert stages[0] == "spray"
    assert "dictionary" in stages
    assert "pattern" in stages
    assert stages.index("spray") < stages.index("dictionary") < stages.index("pattern")


def test_enumeration_plan_interleaves_accounts_and_decoys(db):
    cfg = {"target_mode": "all", "max_attempts": 200}
    plan = build_plan(db, "enumeration", cfg)
    usernames = [c.username for c in plan]
    assert len(usernames) == len(set(usernames))
    assert "aarav.shoots" in usernames  # a real synthetic account
    assert "admin" in usernames  # a decoy from the username dictionary
    # the first four entries alternate between real accounts and decoys
    first_four = usernames[:4]
    assert sum(1 for u in first_four if "." in u) == 2
    assert all(c.stage == "enumeration" and c.candidate_source == "username_probe" for c in plan)


def test_missing_password_source_yields_empty_plan(db):
    plan = build_plan(db, "dictionary", {"target_mode": "list", "usernames": ["a"], "dictionary_id": None, "custom_passwords": []})
    assert plan == []


def test_username_dictionary_target_mode(db):
    dictionary = db.query(Dictionary).filter(Dictionary.kind == "username").first()
    cfg = {"custom_passwords": ["x1"], "mutations": False, "target_mode": "username_dictionary", "username_dictionary_id": dictionary.id, "max_attempts": 5}
    plan = build_plan(db, "dictionary", cfg)
    assert [c.username for c in plan] == list(dictionary.words[:5])


def test_strategy_metadata_lists_all_ids():
    assert set(strategies.STRATEGY_IDS) == {"dictionary", "spraying", "stuffing", "pattern", "hybrid", "enumeration"}
    assert strategies.TARGET_MODES == ["all", "list", "username_dictionary"]
