"""Import session cookies from a Chrome HAR export into data/sessions/."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlparse

import yaml

from db_manager import init_db_manager, load_config
from session_loader import apply_account_session_files, sessions_dir


def collect_cookies(har_path: Path) -> dict[str, str]:
    data = json.loads(har_path.read_text(encoding="utf-8"))
    cookies: dict[str, str] = {}
    for entry in data.get("log", {}).get("entries", []):
        for c in entry.get("request", {}).get("cookies", []):
            if c.get("name"):
                cookies[c["name"]] = c.get("value", "")
        for c in entry.get("response", {}).get("cookies", []):
            if c.get("name"):
                cookies[c["name"]] = c.get("value", "")
        for h in entry.get("request", {}).get("headers", []):
            if h.get("name", "").lower() == "cookie":
                for part in h["value"].split(";"):
                    part = part.strip()
                    if "=" in part:
                        k, v = part.split("=", 1)
                        cookies[k.strip()] = v.strip()
    return cookies


def har_summary(har_path: Path) -> None:
    data = json.loads(har_path.read_text(encoding="utf-8"))
    entries = data.get("log", {}).get("entries", [])
    print(f"HAR: {har_path.name} — {len(entries)} entries")
    auth_hits: list[str] = []
    for e in entries:
        u = e["request"]["url"]
        if not any(x in u for x in ("mahojin.ai", "dynamicauth.com")):
            continue
        if any(
            x in u
            for x in (
                "/api/auth/",
                "signin",
                "callback",
                "/nonce",
                "check-in",
                "/api/user/",
                "linked-social",
            )
        ):
            auth_hits.append(f"  {e['request']['method']} {e['response']['status']} {u.split('?')[0]}")
    if auth_hits:
        print("Auth-related requests:")
        print("\n".join(auth_hits[:30]))
    else:
        print("Auth login NOT captured — HAR starts after Google login (browse only).")
        print("Re-export HAR: DevTools → Network → check 'Include cookies' → login from scratch.")

    for e in entries:
        t = e.get("response", {}).get("content", {}).get("text", "")
        if t and "linked-social" in e["request"]["url"]:
            print("Google account:", t[:300])
        if t and e["request"]["url"].endswith("/api/point"):
            print("Points:", t)


def har_wallet_login_hint(har_path: Path) -> None:
    data = json.loads(har_path.read_text(encoding="utf-8"))
    for e in data.get("log", {}).get("entries", []):
        if "callback/wallet" not in e["request"]["url"]:
            continue
        params = {p["name"]: p.get("value", "") for p in e["request"].get("postData", {}).get("params", [])}
        if params.get("publicWalletAddress"):
            from urllib.parse import unquote
            print("HAR wallet login OK for address:", params["publicWalletAddress"])
            print("HAR message:", unquote(params.get("message", "")))
        if params.get("captchaToken"):
            out = sessions_dir({"paths": {"sessions": "data/sessions"}}) / "har_captcha.txt"
            out.write_text(params["captchaToken"], encoding="utf-8")
            print(f"HAR captcha token saved -> {out} (one-time, expires quickly)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Import cookies from HAR into mahojin sessions")
    parser.add_argument("har", help="Path to .har file")
    parser.add_argument("--account-id", type=int, default=1)
    parser.add_argument("--analyze-only", action="store_true", help="Only print HAR summary")
    args = parser.parse_args()

    har_path = Path(args.har)
    if not har_path.exists():
        raise SystemExit(f"File not found: {har_path}")

    har_summary(har_path)
    har_wallet_login_hint(har_path)
    if args.analyze_only:
        return

    cookies = collect_cookies(har_path)
    session_keys = [k for k in cookies if "next-auth" in k.lower() or "session" in k.lower()]
    if not session_keys:
        raise SystemExit(
            "No session cookies in HAR. Export again with 'Include cookies' enabled in Chrome."
        )

    config = load_config()
    out = sessions_dir(config) / f"{args.account_id}.json"
    out.write_text(json.dumps(cookies, indent=2), encoding="utf-8")
    print(f"Saved {len(cookies)} cookies ({len(session_keys)} session) → {out}")

    db = init_db_manager(config)
    if apply_account_session_files(db, args.account_id, config):
        print(f"DB account {args.account_id} updated — run: py -3 main.py report")


if __name__ == "__main__":
    main()
