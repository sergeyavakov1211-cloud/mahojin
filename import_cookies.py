"""Import browser cookies into SQLite for an account (skip captcha on next run)."""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from db_manager import init_db_manager, load_config
from mahojin_api import MahojinClient
from session_loader import apply_account_session_files, sessions_dir


def parse_cookie_header(raw: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        cookies[name.strip()] = value.strip()
    return cookies


async def verify_session(config: dict, account_id: int) -> None:
    db = init_db_manager(config)
    accounts = db.list_accounts(start_id=account_id)
    if not accounts:
        return
    acc = accounts[0]
    client = MahojinClient(
        config=config,
        db=db,
        account_id=acc.id,
        email=acc.email,
        proxy=acc.proxy or "",
        user_agent=acc.user_agent or "Mozilla/5.0",
        accept_language=acc.accept_language,
    )
    try:
        if not await client.ping():
            print("Warning: imported cookies did not restore a session")
            return
        profile = await client.get_user_profile()
        linked = client._profile_wallet_address(profile)
        expected = client.address_from_private_key(acc.private_key)
        print("Session OK. Linked wallet:", linked or "(none)")
        print("wallets.txt expects:", expected)
        if linked and linked.lower() != expected.lower():
            print("WARNING: linked wallet differs from private key in wallets.txt")
    finally:
        await client.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Import Mahojin session cookies for an account")
    parser.add_argument("--account-id", type=int, default=1, help="Account id in DB (default: 1)")
    parser.add_argument(
        "--cookies",
        help='Cookie header string or JSON object, e.g. "__Secure-next-auth.session-token=..."',
    )
    parser.add_argument("--file", help="Path to file with cookies (header or JSON)")
    parser.add_argument("--no-verify", action="store_true", help="Skip session verification")
    args = parser.parse_args()

    config = load_config()
    raw = args.cookies or ""
    if args.file:
        raw = Path(args.file).read_text(encoding="utf-8").strip()

    if not raw:
        raise SystemExit("Provide --cookies or --file")

    raw = raw.strip()
    if raw.startswith("{"):
        cookies = {k: str(v) for k, v in json.loads(raw).items()}
    else:
        cookies = parse_cookie_header(raw)

    if not any("next-auth" in k for k in cookies):
        raise SystemExit("No next-auth cookies found — export from app.mahojin.ai after Google login")

    db = init_db_manager(config)
    if not db.get_account(args.account_id):
        raise SystemExit(f"Account id={args.account_id} not found")

    db.save_cookies(args.account_id, cookies)
    print(f"Saved {len(cookies)} cookie(s) for account {args.account_id} (encrypted={db._crypto is not None})")

    if not args.no_verify:
        asyncio.run(verify_session(config, args.account_id))


if __name__ == "__main__":
    main()
