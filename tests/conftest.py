"""Shared pytest fixtures: isolated SQLite database, app client, lab helpers."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Isolated database for the test session. Must be set before the app modules import config.
_TMP_DIR = tempfile.mkdtemp(prefix="nightfall-test-")
os.environ["NIGHTFALL_DB"] = str(Path(_TMP_DIR) / "nightfall-test.db")


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def clean_lab(client):
    """Restore default target configuration and clear lockouts/blocks before every test."""
    from app.lab import DEFAULT_LAB

    res = client.put("/api/lab/config", json=dict(DEFAULT_LAB))
    assert res.status_code == 200, res.text
    res = client.post("/api/lab/reset")
    assert res.status_code == 200, res.text
    yield


@pytest.fixture
def fast_lab(client):
    """Return a helper that reconfigures the target for fast, deterministic campaign tests."""

    def _apply(**overrides):
        from app.lab import DEFAULT_LAB

        cfg = dict(DEFAULT_LAB)
        cfg.update({
            "waf_enabled": False,
            "rate_limit_max_attempts": 5000,
            "lockout_threshold": 500,
            "detection_sensitivity": 0,
            "base_latency_ms": 0,
            "timing_leak_ms": 0,
            "success_latency_ms": 0,
        })
        cfg.update(overrides)
        res = client.put("/api/lab/config", json=cfg)
        assert res.status_code == 200, res.text
        return cfg

    return _apply


def wait_for_finish(client, assessment_id, timeout=40.0):
    """Poll an assessment until it reaches a final state."""
    deadline = time.time() + timeout
    detail = None
    while time.time() < deadline:
        detail = client.get(f"/api/assessments/{assessment_id}").json()
        if detail["status"] in ("completed", "stopped", "failed"):
            return detail
        time.sleep(0.08)
    raise AssertionError(f"Assessment {assessment_id} did not finish within {timeout}s (status={detail and detail.get('status')})")
