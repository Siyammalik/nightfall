# NIGHTFALL — Authentication Security Assessment Lab

NIGHTFALL is a self-contained security lab for testing credential attacks against a
**synthetic Instagram-style authentication target**. It has an automated simulation engine
(dictionary, spraying, stuffing, pattern analysis, hybrid, enumeration), a configurable
in-process target, a database, a live dashboard and an automated test suite.

**Scope.** The "target" is a local simulated authentication service inside this application.
It never contacts Instagram or any other external system. All 26 accounts, passwords,
emails and breach "sources" are fictional seed data. The tool is for training, detection
engineering and demonstrating the assessment workflow. Do not point it at real services —
the engine has no HTTP client and only talks to the local lab.

---

## Features

| Area | What it does |
| --- | --- |
| Attack engine | Dictionary attack with pattern mutations, password spraying, credential stuffing (seeded leaked pairs), username pattern analysis, hybrid campaigns, account enumeration probes |
| Execution control | Configurable concurrency (1–32 workers), pacing delay + jitter (global attempt scheduler), max attempt cap, reproducible seed, start / pause / resume / stop, background threads |
| Synthetic target ("lab") | PBKDF2-SHA256 credential check, MFA challenges (TOTP/SMS), session issuing with cookie flags and token length, per-account lockout, per-source rate limiting, gateway burst blocking (WAF-style), anomaly detection rules (burst, spray, stuffing, dictionary sequence, enumeration probe), simulated latency and timing side channel, account enumeration leak messages |
| Analysis | Outcome statistics, detection rate and per-rule breakdown, latency percentiles, timeline buckets, credential pattern statistics, 15+ finding rules, weighted risk score 0–100 and grade A–F |
| Reports | JSON report (`/api/assessments/{id}/report`) and downloadable Markdown report (`/api/assessments/{id}/report.md`) with executive summary, findings, evidence, recovered credentials and remediation plan |
| Dashboard | Operations overview (KPIs, outcome donut, risk gauge, campaigns, live telemetry, recent attempts, risk history), assessment detail with live timeline, findings, attempt table with filters, telemetry feed |
| Lab target page | Edit every target weakness (gateway, rate limit, lockout, sensitivity, enumeration leak, MFA enforcement, session cookie flags, token length, lifetime, password policy), load "default" or "hardened" presets, reset lab state |
| Synthetic accounts | Browse the directory with password class, breach source, MFA status and live lock state; add new accounts |
| Dictionaries | Four built-in lists (Top 50, Instagram-style, Breach Corpus 2026, Common Usernames) plus custom password/username dictionaries; pattern analysis and mutation previews |
| Telemetry | Global audit log of engine, target defense, MFA, session and configuration events |
| Tests | pytest suite for the lab, strategy planner and API end-to-end flows |

---

## Quick start

Requirements: Python 3.11+ (tested on 3.12). No Node.js or build step is needed — the frontend is a static single-page app served by FastAPI.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# start the server (from the project root)
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open <http://localhost:8000>.

The database (`nightfall.db`, SQLite) is created automatically on first start and seeded with
the built-in dictionaries, the 26 synthetic accounts and the default lab configuration.
Interactive API docs are at <http://localhost:8000/docs>.

### Run the tests

```bash
.venv/bin/python -m pytest -q
```

Tests use a separate temporary SQLite database (`NIGHTFALL_DB`) and never touch `nightfall.db`.

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `NIGHTFALL_DB` | `./nightfall.db` | SQLite database file path |
| `NIGHTFALL_DATABASE_URL` | `sqlite:///<NIGHTFALL_DB>` | Full SQLAlchemy URL (overrides `NIGHTFALL_DB`) |

---

## Using the dashboard

1. **Dashboard** shows KPIs, the outcome donut, current risk posture, campaigns, live telemetry, recent attempts and risk history. It refreshes every 3 seconds.
2. **New assessment** (top bar or any "New assessment" button) opens the campaign form:
   * strategy (dictionary, spraying, stuffing, pattern, hybrid, enumeration),
   * password source: a password dictionary and/or custom passwords, mutations on/off,
   * target mode: all active accounts, explicit usernames, or a username dictionary,
   * concurrency, pacing delay + jitter, max attempts, seed, simulated source IP,
   * "Start immediately".
3. **Assessment detail** opens automatically after creation. It shows a live progress bar, stats, an attempt timeline (all attempts / control triggered / valid password), outcome distribution, recovered credentials, control events, findings with evidence and remediation, the attempt table (filter by outcome, control state, username; load more) and campaign telemetry. Use **Pause / Resume / Stop** to control the run. When it finishes, **Report** and **Markdown** appear.
4. **Lab target** lets you make the target weaker or stronger and then re-run the same campaign to compare. **Reset lab state** clears lockouts, failed counters, rate-limit windows and gateway blocks. Attempts, assessments and events stay in the database.
5. **Synthetic accounts**, **Dictionaries** and **Telemetry** pages cover the data set, custom wordlists and the audit trail.

### Example experiments

All examples assume the default lab configuration (medium detection, burst block after 10 failures in a window, block for 25 s, rate limit 12 per 60 s, lockout 5, enumeration leak on).

| Goal | Settings |
| --- | --- |
| Crack weak passwords | Strategy `dictionary`, dictionary `Top 50 - Simulated Leak`, mutations on, targets "All active synthetic accounts", concurrency 5, delay 100 ms, max attempts 250, seed 20261020. Weak accounts crack early; gateway blocks slow the rest; risk score lands in the D/F range. |
| Demonstrate spraying | Strategy `spraying`, dictionary `Top 50`, spray count 3, pacing 150 ms. Every account gets "123456" first: `aarav.shoots` falls immediately, then the burst rule + gateway block stop the run. |
| Account enumeration | Strategy `enumeration`, targets "All". Real accounts and decoys are interleaved. With the enumeration leak on, the report shows a **high** finding for distinct error messages and a **medium** finding for the timing gap. |
| MFA stops a valid password | Lab: disable gateway and raise limits (or load "hardened" preset with gateway off). Strategy `dictionary`, custom password `R@vi!lens#92`, targets `lens.of.ravi` only. Outcome is `MFA required`; the report notes MFA interrupted every valid password. |
| Hardened target | Click **Load hardened preset** → **Save configuration**. Detection is high, burst block 300 s, limit 5/60 s, lockout 5 (900 s), no enumeration leak, cookies Secure/HttpOnly/SameSite=Lax, 32-byte tokens with rotation, 2 h lifetime, 12-char complex passwords with breach screening. Re-run a campaign: it gets blocked quickly and the findings mostly become informational. |
| Pattern attack | Strategy `pattern`, targets "All" with the gateway off and lockout raised. Username-derived guesses (`rohan2025`, `kabir!2025`, …) reach `rohan.runs` (no MFA → valid password) and `kabir.lens` (MFA challenge). |

Reproducibility: the plan order is deterministic. With the same seed, dictionary, targets and
lab configuration, a campaign produces the same attempt sequence (verified by a test).

---

## Architecture

```
app/
  main.py         FastAPI app, static frontend mount, startup seeding + interrupted-run recovery
  api.py          All /api routes, validation, serialization, reports
  lab.py          Synthetic authentication target: LabSettings, SyntheticAuthLab, detection rules, telemetry
  strategies.py   Target resolution, mutation/mutation pattern candidates, plan builders for 6 strategies
  runner.py       Background campaign runner: worker threads, pacer, pause/resume/stop, persistence
  scoring.py      Summary computation, timeline, finding rules, risk score/grade, report builder + Markdown
  dictionaries.py Built-in word lists, mutation generator, credential pattern analysis
  passwords.py    PBKDF2 hashing, verification, password class heuristic
  seed.py         Built-in dictionaries and 26 synthetic accounts
  models.py       SQLAlchemy models
  database.py     Engine, session factory, SQLite PRAGMAs
  config.py       Paths, env vars, defaults
  static/
    index.html    App shell (sidebar, top bar)
    app.js        Single-page app: router, views, charts, modals, polling
    styles.css    Design system
tests/
  conftest.py     Isolated DB, TestClient, lab reset / fast-lab fixtures
  test_lab.py     Target unit tests (MFA, lockout, rate limit, WAF, detection rules, timing, ...)
  test_strategies.py  Mutation, pattern analysis, plan ordering, determinism, strategies
  test_api.py     End-to-end API flows (campaigns, findings, reports, controls, reproducibility)
```

### Database schema (SQLite via SQLAlchemy 2)

| Table | Contents |
| --- | --- |
| `accounts` | Synthetic Instagram-style accounts: username, display name, email, category, bio, PBKDF2 hash + salt, password class (`weak`/`medium`/`strong`), password source label, MFA flag/method, live `failed_attempts`, `locked_until`, last attempt/outcome |
| `dictionaries` | Name, kind (`password`/`username`), description, source, JSON `words`, builtin flag |
| `lab_config` | Single row (id=1) with the JSON target policy (see LabSettings below) |
| `assessments` | Name, description, strategy, status (`draft`/`running`/`paused`/`completed`/`stopped`/`failed`), JSON `config`, JSON `summary`, risk score + grade, total attempts, seed, timestamps |
| `attempts` | One row per attempt: assessment, seq, username, password tried, outcome, HTTP status, message, latency, detected flag + rule, `user_exists`, MFA flag, stage, candidate source, pattern, source IP, session info, timestamp |
| `findings` | Assessment, severity, category, title, description, JSON evidence, remediation |
| `events` | Telemetry/audit events: assessment (nullable), kind, level (`info`/`success`/`warn`/`critical`), message, JSON data, timestamp |
| `source_state` | Per source IP: rate-limit window start/count/failures, recent trials for anomaly rules, gateway block deadline and reason |

### Engine pipeline

1. `POST /api/assessments` validates input and calls `strategies.build_plan()` once. The plan is an ordered list of candidates (`username`, `password`, `stage`, `candidate_source`, `pattern`) capped at `max_attempts`. An empty plan is rejected with 422 so every stored campaign is runnable.
2. `runner.start_assessment()` spawns a control thread. The control thread rebuilds the deterministic plan, records `planned_attempts`, then starts `concurrency` worker threads.
3. Workers pull the next candidate index under a lock, wait for their pacing slot from the shared `Pacer` (delay + jitter), call `LAB.authenticate()` and insert the resulting `attempts` row. Each worker uses its own DB session and RNG (`seed`, worker id). Failures in one attempt are logged and never stop the campaign.
4. `LAB.authenticate()` runs the target logic under a state lock: gateway block check → rate limit → account lockout → credential verification (PBKDF2) → MFA challenge or session issue → failure counters → per-IP window trial log → anomaly rules (burst, enumeration probe, spray, stuffing, dictionary sequence) → detection/block/lockout events. Simulated latency is slept outside the lock.
5. Pause sets a flag the workers wait on; resume clears it; stop sets a flag the workers check before each attempt. The control thread joins the workers, then calls `scoring.analyze_assessment()` to compute the summary, findings and risk score for the full or partial run and sets the final status.

### LabSettings (target policy)

Gateway: `waf_enabled`, `waf_block_duration_seconds`, `detection_sensitivity` (0–3).
Throttling: `rate_limit_max_attempts`, `rate_limit_window_seconds`, `lockout_threshold`, `lockout_duration_seconds`.
Authentication: `enumeration_leak`, `mfa_enforced`, `base_latency_ms`, `timing_leak_ms`, `success_latency_ms`.
Session: `session_cookie_secure`, `session_cookie_httponly`, `session_cookie_samesite`, `session_token_bytes`, `session_rotation`, `session_lifetime_minutes`.
Password policy: `password_min_length`, `password_require_complexity`, `password_breach_check`.

Detection thresholds per sensitivity (inside one rate-limit window):
sensitivity 1/2/3 → burst 20/10/6 failures, spray 7/4/3 distinct users on one password, stuffing 14/8/5 distinct users, dictionary sequence 10/5/3 consecutive failures, enumeration probe 8/4/3 unknown-user failures. Rule priority: burst → enumeration probe → spray → stuffing → dictionary sequence. A burst triggers the gateway block only when `waf_enabled` is true. Sensitivity 0 disables the anomaly layer (lockout, rate limit and an already active gateway block still apply).

### Risk model

| Severity | Weight |
| --- | --- |
| critical | 28 |
| high | 16 |
| medium | 8 |
| low | 3 |
| info | 0 |

Score = sum of finding weights, capped at 100. Grades: A ≤ 14 (Hardened), B ≤ 34 (Low risk), C ≤ 54 (Moderate risk), D ≤ 74 (High risk), F ≤ 100 (Critical risk).

Finding categories: `credentials` (recovered passwords), `mfa` (enforcement and coverage), `enumeration` (message/timing leaks), `rate_limiting`, `lockout` (threshold and DoS trade-off), `password_policy` (weak policy, breach screening), `session` (cookie flags, token entropy, rotation, lifetime), `detection` (coverage, gateway block, gateway disabled, detection disabled), `patterns` (credential pattern analysis, informational).

### Detection rate

`detection.rate` = requests that reached the authentication logic and raised a control (detection, lockout or rate limit) ÷ requests that reached the authentication logic. Requests rejected only because a gateway block was already active (`blocked`) are counted separately as `blocked_responses` so one block does not inflate the rate.

---

## API reference (prefix `/api`)

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Liveness |
| GET | `/meta` | Strategies, target modes, outcomes, rule labels, defaults |
| GET | `/dashboard` | Totals, risk, outcomes, campaigns, events, recent attempts, risk history |
| GET | `/accounts` | Synthetic directory with live lock state |
| POST | `/accounts` | Add a synthetic account |
| GET | `/dictionaries` | List dictionaries with pattern summary and preview |
| POST | `/dictionaries` | Create a password/username dictionary (`words` array or newline `text`) |
| GET | `/dictionaries/{id}` | Dictionary with all words, patterns, mutation examples |
| GET / PUT | `/lab/config` | Read / update target policy (partial update allowed) |
| POST | `/lab/reset` | Clear lockouts, counters, rate-limit windows, gateway blocks |
| GET | `/assessments` | List campaigns with live progress |
| POST | `/assessments` | Validate, build the plan, create (and optionally start) a campaign |
| GET | `/assessments/{id}` | Detail: config, summary, live stats, outcome counts, rule counts, timeline, findings |
| POST | `/assessments/{id}/start` | Start a draft/failed campaign |
| POST | `/assessments/{id}/pause` | Pause a running campaign |
| POST | `/assessments/{id}/resume` | Resume a paused campaign |
| POST | `/assessments/{id}/stop` | Stop a campaign and analyse partial results |
| GET | `/assessments/{id}/attempts` | Attempt history; `limit`, `offset`, `outcome`, `detected=1/0`, `username` |
| GET | `/assessments/{id}/events` | Campaign telemetry |
| GET | `/assessments/{id}/report` | JSON report (after completion/stop) |
| GET | `/assessments/{id}/report.md` | Markdown report download |
| GET | `/events` | Global telemetry (`limit`, `after_id`) |
| GET | `/attempts` | Global recent attempts (`limit`, `after_id`) |

Example: create and start a spray campaign with curl.

```bash
curl -s -X POST http://localhost:8000/api/assessments \
  -H 'Content-Type: application/json' \
  -d '{"name":"Spray demo","strategy":"spraying","dictionary_id":1,"spray_count":3,"target_mode":"all","concurrency":5,"delay_ms":100,"max_attempts":120,"seed":20261020,"start":true}'
```

---

## Seed data (all fictional)

* **26 synthetic accounts** across creator, photography, travel, food, fitness, music, art, fashion, beauty, lifestyle, tech and dance categories. 9 have MFA. Weak accounts use passwords that are weak or pattern-derived (for example `123456`, `qwerty`, `password`, `abc123`, `iloveyou`, `sunset2024`, `wanderlust`, `foodie123`, `rohan2025`, `kabir!2025`); strong accounts use unique random-style passwords (for example `R@vi!lens#92`).
* **Built-in dictionaries**: Top 50 – Simulated Leak (50 passwords), Instagram-Style Passwords (44), Breach Corpus 2026 (75), Common Usernames – Enumeration (35).

---

## Notes and limits

* The lab is single-process. State lives in SQLite (WAL mode) and in process memory for runner controls. A server restart closes running assessments as `stopped` and analyses whatever was persisted.
* Concurrency is real (worker threads). SQLite serialises writes; each attempt commits quickly and the lab state lock is held only for the state transition, not for the simulated latency.
* Not included on purpose: no network client, no external targets, no CAPTCHA solving, no session replay after a valid login. A recovered password or an MFA challenge is the end of the simulated path.
