"""Portable path helpers — all relative paths resolve from the app folder."""

from __future__ import annotations

from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent


def resolve_path(path: str | Path) -> Path:
    p = Path(path)
    if p.is_absolute():
        return p
    return (APP_ROOT / p).resolve()


def resolve_sqlite_url(url: str) -> str:
    if not url.startswith("sqlite:///"):
        return url
    if url.startswith("sqlite:////"):
        return url
    rel = url[len("sqlite:///") :]
    abs_path = resolve_path(rel)
    return "sqlite:///" + abs_path.as_posix()
