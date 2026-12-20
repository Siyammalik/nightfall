"""Application configuration for NIGHTFALL."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("NIGHTFALL_DB", str(BASE_DIR / "nightfall.db")))
DATABASE_URL = os.environ.get("NIGHTFALL_DATABASE_URL") or f"sqlite:///{DB_PATH}"
STATIC_DIR = Path(__file__).resolve().parent / "static"

DEFAULT_SEED = 20261020
APP_VERSION = "1.0.0"
APP_NAME = "NIGHTFALL"
