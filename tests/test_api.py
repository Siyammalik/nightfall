"""End-to-end API tests: seed data, configuration, campaigns, controls and reports."""

from __future__ import annotations

import time

from conftest import wait_for_finish


def _dict(client, name_like: str, kind: str = "password"):
    items = client.get("/api/dictionaries").json()["items"]
    return next(d for d in items if d["kind"] == kind and name_like in d["name"])


def _account_usernames(client, limit: int):
    items = client.get("/api/accounts").json()["items"]
    return [a["username"] for a in items if a["username"] != "zz.test.account"][:limit]


def _create(client, **body):
    payload = {"name": "Test campaign", "strategy": "dictionary", "start": True, "delay_ms": 0, "concurrency": 4}
    payload.update(body)
    res = client.post("/api/assessments", json=payload)
    assert res.status_code == 201, res.text
    return res.json()


def _attempts(client, aid, **params):
    query = "&".join(f"{k}={v}" for k, v in params.items())
    res = client.get(f"/api/assessments/{aid}/attempts?limit=500" + ("&" + query if query else ""))
    assert res.status_code == 200, res.text
    return res.json()


# --------------------------------------------------------------------------- basics
def test_health_and_meta(client):
    health = client.get("/api/health").json()
    assert health["status"] == "ok"
    meta = client.get("/api/meta").json()
    assert {s["id"] for s in meta["strategies"]} == {"dictionary", "spraying", "stuffing", "pattern", "hybrid", "enumeration"}
    assert meta["outcomes"] == ["success", "mfa_required", "invalid_credentials", "locked", "rate_limited", "blocked"]
    assert len(meta["rule_labels"]) >= 8
    assert meta["default_seed"] == 20261020


def test_seed_data(client):
    accounts = client.get("/api/accounts").json()
    seeded = [a for a in accounts["items"] if a["username"] != "zz.test.account"]
    assert len(seeded) == 26
    assert sum(1 for a in seeded if a["mfa_enabled"]) == 9
    assert all(a["password_class"] in ("weak", "medium", "strong") for a in seeded)
    weak = [a["username"] for a in seeded if a["password_class"] == "weak"]
    assert "aarav.shoots" in weak and "maya.captures" in weak

    dicts = client.get("/api/dictionaries").json()["items"]
    builtin = [d for d in dicts if d["builtin"]]
    assert len(builtin) == 4
    assert sum(1 for d in builtin if d["kind"] == "password") == 3
    assert sum(1 for d in builtin if d["kind"] == "username") == 1
    top = _dict(client, "Top 50")
    assert top["words_count"] == 50
    assert top["patterns"]["total"] == 50


def test_dashboard_shape(client):
    dash = client.get("/api/dashboard").json()
    for key in ("totals", "risk", "outcome_counts", "assessments", "events", "recent_attempts", "risk_history", "strategy_breakdown"):
        assert key in dash
    totals = dash["totals"]
    assert totals["accounts"] >= 26
    assert totals["dictionaries"] >= 4
    assert set(dash["outcome_counts"].keys()) == {"success", "mfa_required", "invalid_credentials", "locked", "rate_limited", "blocked"}


def test_static_frontend_is_served(client):
    index = client.get("/")
    assert index.status_code == 200
    assert "NIGHTFALL" in index.text
    js = client.get("/static/app.js")
    assert js.status_code == 200 and "renderDashboard" in js.text
    css = client.get("/static/styles.css")
    assert css.status_code == 200 and ".kpi-grid" in css.text


# --------------------------------------------------------------------------- lab config
def test_lab_config_roundtrip(client):
    cfg = client.get("/api/lab/config").json()
    assert cfg["rate_limit_max_attempts"] == 12
    assert cfg["detection_sensitivity"] == 2
    res = client.put("/api/lab/config", json={"detection_sensitivity": 1, "rate_limit_max_attempts": 30})
    assert res.status_code == 200
    body = res.json()
    assert body["detection_sensitivity"] == 1 and body["rate_limit_max_attempts"] == 30
    assert client.get("/api/lab/config").json()["detection_sensitivity"] == 1


def test_lab_config_validation(client):
    assert client.put("/api/lab/config", json={}).status_code == 422
    assert client.put("/api/lab/config", json={"detection_sensitivity": 9}).status_code == 422
    assert client.put("/api/lab/config", json={"lockout_threshold": 0}).status_code == 422


def test_lab_reset_clears_locks(client):
    client.put("/api/lab/config", json={"lockout_threshold": 2, "detection_sensitivity": 0})
    for pw in ("bad-1", "bad-2"):
        client.post("/api/assessments", json={"name": "noop"})  # never created: validation error expected
    # drive two failures through a tiny campaign on one account
    res = client.post("/api/assessments", json={
        "name": "Lock helper", "strategy": "dictionary", "custom_passwords": ["bad-1", "bad-2"],
        "mutations": False, "target_mode": "list", "usernames": ["ishita.art"],
        "max_attempts": 2, "delay_ms": 0, "concurrency": 1, "start": True,
    })
    assert res.status_code == 201
    wait_for_finish(client, res.json()["id"])
    accounts = {a["username"]: a for a in client.get("/api/accounts").json()["items"]}
    assert accounts["ishita.art"]["locked"] is True
    assert accounts["ishita.art"]["failed_attempts"] == 2
    assert client.post("/api/lab/reset").json()["ok"] is True
    accounts = {a["username"]: a for a in client.get("/api/accounts").json()["items"]}
    assert accounts["ishita.art"]["locked"] is False
    assert accounts["ishita.art"]["failed_attempts"] == 0


# --------------------------------------------------------------------------- accounts and dictionaries
def test_account_creation_validation(client):
    res = client.post("/api/accounts", json={"username": "zz.test.account", "password": "qwerty", "display_name": "ZZ Test", "mfa_enabled": True})
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["username"] == "zz.test.account"
    assert body["password_class"] == "weak"
    assert body["mfa_enabled"] is True
    assert body["email"].endswith("@lab.example")
    # duplicate username
    assert client.post("/api/accounts", json={"username": "ZZ.Test.Account", "password": "x"}).status_code == 409
    # missing password / too short username
    assert client.post("/api/accounts", json={"username": "another.user"}).status_code == 422
    assert client.post("/api/accounts", json={"username": "x", "password": "y"}).status_code == 422


def test_dictionary_creation_validation(client):
    res = client.post("/api/dictionaries", json={
        "name": "Custom Test List", "kind": "password", "description": "unit test list",
        "text": "alpha\nbeta\n\nalpha\ngamma\n",
    })
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["words"] == ["alpha", "beta", "gamma"]
    assert body["words_count"] == 3
    assert body["patterns"]["total"] == 3
    detail = client.get(f"/api/dictionaries/{body['id']}").json()
    assert detail["words"] == ["alpha", "beta", "gamma"]
    assert detail["mutations_sample"]
    # duplicates are rejected by name
    assert client.post("/api/dictionaries", json={"name": "custom test list", "words": ["a"]}).status_code == 409
    # empty list and bad kind are rejected
    assert client.post("/api/dictionaries", json={"name": "Empty list", "text": "  \n "}).status_code == 422
    assert client.post("/api/dictionaries", json={"name": "Bad kind", "kind": "emails", "words": ["a"]}).status_code == 422
    assert client.get("/api/dictionaries/999999").status_code == 404


# --------------------------------------------------------------------------- assessments
def test_assessment_creation_validation(client):
    top = _dict(client, "Top 50")
    bad = [
        {"name": "x", "strategy": "telepathy"},
        {"name": "x", "strategy": "dictionary", "dictionary_id": None, "custom_passwords": []},
        {"name": "x", "strategy": "dictionary", "dictionary_id": 999999},
        {"name": "x", "strategy": "dictionary", "dictionary_id": top["id"], "max_attempts": 0},
        {"name": "x", "strategy": "dictionary", "dictionary_id": top["id"], "concurrency": 99},
        {"name": "x", "strategy": "dictionary", "dictionary_id": top["id"], "target_mode": "list", "usernames": []},
        {"name": "x", "strategy": "dictionary", "dictionary_id": top["id"], "start": False, "delay_ms": 0},
    ]
    for body in bad[:-1]:
        assert client.post("/api/assessments", json=body).status_code == 422, body
    # a draft with valid settings is accepted
    draft = _create(client, name="Draft only", dictionary_id=top["id"], target_mode="list", usernames=["maya.captures"], max_attempts=5, start=False)
    assert draft["status"] == "draft"
    assert draft["planned_attempts"] == 5
    assert draft["live"]["can_start"] is True
    assert len(draft["summary"]["preview"]) >= 1
    assert client.get(f"/api/assessments/{draft['id']}/report").status_code == 409
    assert client.get(f"/api/assessments/{draft['id']}/report.md").status_code == 409
    assert client.get("/api/assessments/999999").status_code == 404


def test_dictionary_campaign_end_to_end(client, fast_lab):
    fast_lab()
    top = _dict(client, "Top 50")
    created = _create(
        client, name="Dictionary e2e", description="two weak accounts",
        dictionary_id=top["id"], custom_passwords=["not-a-real-password"], mutations=False,
        target_mode="list", usernames=["aarav.shoots", "alex.rider"], max_attempts=24,
        concurrency=3, delay_ms=0, seed=1234,
    )
    aid = created["id"]
    detail = wait_for_finish(client, aid)
    assert detail["status"] == "completed"
    assert detail["progress"] == 100.0
    assert detail["done_attempts"] == detail["planned_attempts"] == 24
    assert detail["live"]["finished"] is True

    summary = detail["summary"]
    assert summary["outcome_counts"]["success"] == 2
    assert summary["outcome_counts"]["invalid_credentials"] == 22
    assert {c["username"] for c in summary["compromised"]} == {"aarav.shoots", "alex.rider"}
    # first valid password is found at attempt #3: custom word x 2 users, then "123456" on aarav.shoots
    assert min(c["seq"] for c in summary["compromised"]) == 3
    assert summary["detection"]["detected"] == 0
    assert summary["detection"]["rate"] == 0.0
    assert summary["latency"]["avg"] < 5.0  # only the small simulated jitter remains
    assert summary["pattern_analysis"]["total"] >= 51

    assert detail["risk_score"] >= 60
    assert detail["risk_grade"] in ("D", "F")
    titles = [f["title"] for f in detail["findings"]]
    severities = {f["severity"] for f in detail["findings"]}
    assert any("Valid passwords recovered for 2 account(s)" == t for t in titles)
    assert "critical" in severities
    assert detail["findings"][0]["severity"] == "critical"  # sorted by severity

    # attempts feed and filters
    all_attempts = _attempts(client, aid)
    assert all_attempts["total"] == 24
    seqs = [a["seq"] for a in all_attempts["items"]]
    assert seqs == sorted(seqs, reverse=True)
    winners = _attempts(client, aid, outcome="success")
    assert winners["total"] == 2
    assert {a["username"] for a in winners["items"]} == {"aarav.shoots", "alex.rider"}
    invalid = _attempts(client, aid, outcome="invalid_credentials", detected="0")
    assert invalid["total"] == 22
    filtered = _attempts(client, aid, username="aarav")
    assert filtered["total"] == 12

    # events were recorded for the campaign
    events = client.get(f"/api/assessments/{aid}/events").json()["items"]
    kinds = {e["kind"] for e in events}
    assert "assessment.created" in kinds and "assessment.started" in kinds and "assessment.completed" in kinds
    assert "auth.session_issued" in kinds

    # reports
    report = client.get(f"/api/assessments/{aid}/report").json()
    assert report["meta"]["assessment_id"] == aid
    assert "NIGHTFALL" in report["executive_summary"]
    assert report["risk"]["score"] == detail["risk_score"]
    assert len(report["compromised_accounts"]) == 2
    assert report["remediation_plan"]
    md = client.get(f"/api/assessments/{aid}/report.md")
    assert md.status_code == 200
    assert md.text.startswith("# NIGHTFALL Security Assessment Report - Dictionary e2e")
    assert "aarav.shoots" in md.text and "123456" in md.text

    # dashboard totals reflect the run
    dash = client.get("/api/dashboard").json()
    assert dash["totals"]["successes"] >= 2
    assert dash["risk"]["assessment_id"] == aid
    assert dash["risk"]["score"] == detail["risk_score"]


def test_enumeration_campaign_finds_leaks(client, fast_lab):
    fast_lab(detection_sensitivity=2, timing_leak_ms=12.0)
    created = _create(client, name="Enumeration e2e", strategy="enumeration", target_mode="all", max_attempts=64, concurrency=4, delay_ms=0, seed=99)
    detail = wait_for_finish(client, created["id"])
    assert detail["status"] == "completed"
    summary = detail["summary"]
    enum = summary["enumeration"]
    assert enum["existing_invalid"] > 0 and enum["missing_invalid"] > 0
    assert enum["existing_messages"] == ["Incorrect password. Please try again."]
    assert enum["missing_messages"] == ["No account found with that username."]
    assert enum["avg_latency_existing"] > enum["avg_latency_missing"]
    rules = summary["detection"]["rules"]
    assert "account_enumeration_probe" in rules
    titles = {f["title"]: f["severity"] for f in detail["findings"]}
    assert titles.get("Account enumeration through different error messages") == "high"
    assert titles.get("Account enumeration through response timing") == "medium"
    # probes use missing-account badge information; no valid password in this strategy
    assert summary["successes"] == 0


def test_mfa_challenge_stops_valid_password(client, fast_lab):
    fast_lab()
    created = _create(
        client, name="MFA e2e", custom_passwords=["R@vi!lens#92"], mutations=False,
        target_mode="list", usernames=["lens.of.ravi"], max_attempts=3, concurrency=1, delay_ms=0,
    )
    detail = wait_for_finish(client, created["id"])
    summary = detail["summary"]
    assert summary["outcome_counts"]["mfa_required"] == 1
    assert summary["successes"] == 0
    assert summary["compromised"] == []
    assert [c["username"] for c in summary["mfa_challenged_accounts"]] == ["lens.of.ravi"]
    assert summary["session_flags"] is None
    mfa_finding = next(f for f in detail["findings"] if f["category"] == "mfa")
    assert mfa_finding["severity"] == "info"
    assert "MFA challenge" in mfa_finding["title"]
    assert not any(f["category"] == "session" for f in detail["findings"])
    assert any(e["kind"] == "auth.mfa_challenge" for e in client.get(f"/api/assessments/{created['id']}/events").json()["items"])


def test_spraying_campaign_under_hardened_target(client):
    # hardened target: gateway on, burst threshold 6, strict rate limit, no enumeration leak
    hardened = client.put("/api/lab/config", json={
        "waf_enabled": True, "waf_block_duration_seconds": 30, "detection_sensitivity": 3,
        "rate_limit_max_attempts": 500, "rate_limit_window_seconds": 60, "lockout_threshold": 5, "lockout_duration_seconds": 300,
        "enumeration_leak": False, "mfa_enforced": True, "base_latency_ms": 0.0, "timing_leak_ms": 0.0, "success_latency_ms": 0.0,
    }).json()
    assert hardened["enumeration_leak"] is False
    top = _dict(client, "Top 50")
    usernames = _account_usernames(client, 12)
    created = _create(client, name="Spray hardened", strategy="spraying", dictionary_id=top["id"], spray_count=2,
                      target_mode="list", usernames=usernames, max_attempts=24, concurrency=1, delay_ms=0, seed=5)
    detail = wait_for_finish(client, created["id"])
    summary = detail["summary"]
    oc = summary["outcome_counts"]
    assert detail["done_attempts"] == 24
    # attempt 1: "123456" hits aarav.shoots (first account alphabetically); failures 2-7: six failures trigger
    # the burst rule (sensitivity 3) and the gateway block; attempts 8-24 are rejected by the active block.
    assert summary["successes"] == 1
    assert oc["invalid_credentials"] == 6
    assert oc["blocked"] == 17
    assert oc["rate_limited"] == 0
    assert "credential_burst" in summary["detection"]["rules"]
    assert "waf_block_active" in summary["detection"]["rules"]
    assert summary["detection"]["requests_reaching_auth"] == 7
    assert summary["detection"]["blocked_responses"] == 17
    titles = " | ".join(f["title"] for f in detail["findings"])
    assert "Security gateway blocked the source IP" in titles
    assert "Account enumeration" not in titles  # enumeration leak disabled -> no leak findings
    report = client.get(f"/api/assessments/{created['id']}/report").json()
    assert report["findings"]


def test_reproducible_with_same_seed(client, fast_lab):
    fast_lab()
    body = dict(
        name="Reproducible", custom_passwords=["sunset2024", "rohan2025", "musiclover", "sara123", "wanderlust"],
        mutations=True, target_mode="list", usernames=["maya.captures", "rohan.runs", "meera.music", "sara.eats"],
        max_attempts=60, concurrency=1, delay_ms=0, seed=31337,
    )
    first = _create(client, **body)
    wait_for_finish(client, first["id"])
    first_attempts = [(a["seq"], a["username"], a["password"], a["outcome"], a["detected"]) for a in reversed(_attempts(client, first["id"])["items"])]

    client.post("/api/lab/reset")
    second = _create(client, **body)
    wait_for_finish(client, second["id"])
    second_attempts = [(a["seq"], a["username"], a["password"], a["outcome"], a["detected"]) for a in reversed(_attempts(client, second["id"])["items"])]

    assert first_attempts == second_attempts
    detail = client.get(f"/api/assessments/{second['id']}").json()
    assert detail["summary"]["successes"] == 4
    assert {c["username"] for c in detail["summary"]["compromised"]} == {"maya.captures", "rohan.runs", "meera.music", "sara.eats"}


def test_pause_resume_stop(client, fast_lab):
    fast_lab()
    top = _dict(client, "Top 50")
    usernames = _account_usernames(client, 8)
    created = _create(client, name="Controls", strategy="dictionary", dictionary_id=top["id"], target_mode="list",
                      usernames=usernames, max_attempts=2000, concurrency=2, delay_ms=25, start=False, seed=3)
    aid = created["id"]
    assert created["status"] == "draft"

    started = client.post(f"/api/assessments/{aid}/start")
    assert started.status_code == 200
    assert started.json()["live"]["can_pause"] is True

    deadline = time.time() + 10
    while time.time() < deadline:
        d = client.get(f"/api/assessments/{aid}").json()
        if d["done_attempts"] >= 6:
            break
        time.sleep(0.05)
    assert d["done_attempts"] >= 6

    paused = client.post(f"/api/assessments/{aid}/pause")
    assert paused.status_code == 200
    assert paused.json()["status"] == "paused"
    time.sleep(0.4)
    n1 = client.get(f"/api/assessments/{aid}").json()["done_attempts"]
    time.sleep(0.45)
    n2 = client.get(f"/api/assessments/{aid}").json()["done_attempts"]
    assert n1 == n2

    resumed = client.post(f"/api/assessments/{aid}/resume")
    assert resumed.status_code == 200
    assert resumed.json()["status"] == "running"
    time.sleep(0.15)

    stopped = client.post(f"/api/assessments/{aid}/stop")
    assert stopped.status_code == 200
    detail = wait_for_finish(client, aid, timeout=15)
    assert detail["status"] == "stopped"
    assert detail["live"]["finished"] is True
    assert 6 <= detail["done_attempts"] < 2000
    assert detail["findings"]  # partial results are analysed
    assert detail["summary"]["total"] == detail["done_attempts"]

    # stopped assessments cannot be restarted in place; reports are available
    assert client.post(f"/api/assessments/{aid}/start").status_code == 409
    assert client.post(f"/api/assessments/{aid}/pause").status_code == 409
    assert client.get(f"/api/assessments/{aid}/report").status_code == 200
    kinds = {e["kind"] for e in client.get(f"/api/assessments/{aid}/events").json()["items"]}
    assert "assessment.paused" in kinds and "assessment.resumed" in kinds and "assessment.stopped" in kinds


def test_global_feeds_and_404s(client):
    events = client.get("/api/events?limit=5").json()["items"]
    assert len(events) <= 5
    assert [e["id"] for e in events] == sorted([e["id"] for e in events], reverse=True)
    attempts = client.get("/api/attempts?limit=5").json()["items"]
    assert len(attempts) <= 5
    assert client.get("/api/assessments/424242").status_code == 404
    assert client.get("/api/assessments/424242/attempts").status_code == 404
    assert client.get("/api/assessments/424242/events").status_code == 404
    assert client.get("/api/assessments/424242/report").status_code == 404
    assert client.get("/api/assessments/424242/report.md").status_code == 404
