"""Project root and credential helpers."""

from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path


def _root() -> Path:
    """Project root: $QAAPI_ROOT, the source checkout, or the working directory (installed package)."""
    if os.getenv("QAAPI_ROOT"):
        return Path(os.environ["QAAPI_ROOT"])
    checkout = Path(__file__).resolve().parents[2]
    return checkout if (checkout / "config" / "regulatory_map.toml").exists() else Path.cwd()


ROOT = _root()


def digest(key: str) -> str:
    """API keys are stored only as their SHA-256 digest."""
    return hashlib.sha256(key.encode()).hexdigest()


def new_key() -> str:
    return "qaapi_" + secrets.token_urlsafe(32)
