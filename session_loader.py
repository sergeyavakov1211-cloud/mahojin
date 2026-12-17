"""Load per-account cookies / hcaptcha tokens from data/sessions/."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from db_manager import DBManager

logger = logging.getLogger(__name__)


def sessions_dir(config: dict[str, Any]) -> Path:
    path = Path(config.get("paths", {}).get("sessions", "data/sessions"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def apply_account_session_files(db: DBManager, account_id: int, config: dict[str, Any]) -> bool:
    """Import cookies JSON into DB if data/sessions/{id}.json exists."""
    base = sessions_dir(config)
    for name in (f"{account_id}.json", f"{account_id}.cookies.json"):
        path = base / name
        if not path.exists():
            continue
        raw = path.read_text(encoding="utf-8").strip()
        cookies = json.loads(raw) if raw.startswith("{") else {}
        if not cookies:
            logger.warning("Empty cookies file: %s", path)
            continue
        db.save_cookies(account_id, cookies)
        logger.info("Loaded session cookies from %s (%d keys)", path, len(cookies))
        return True
    return False


def account_hcaptcha_token(account_id: int, config: dict[str, Any]) -> str:
    base = sessions_dir(config)
    for name in (f"{account_id}.hcaptcha.txt", f"{account_id}.captcha.txt"):
        path = base / name
        if path.exists():
            token = path.read_text(encoding="utf-8").strip()
            if token:
                logger.info("Using hcaptcha token from %s", path)
                return token
    return ""
