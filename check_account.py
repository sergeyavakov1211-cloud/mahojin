"""Check Mahojin session and linked wallet vs wallets.txt private key."""
from __future__ import annotations

import argparse
import asyncio
import logging

from db_manager import init_db_manager, load_config
from mahojin_api import MahojinClient

logging.basicConfig(level=logging.INFO, format="%(message)s")


async def main() -> None:
    parser = argparse.ArgumentParser(description="Show linked wallet for account session")
    parser.add_argument("--account-id", type=int, default=1)
    args = parser.parse_args()

    config = load_config()
    db = init_db_manager(config)
    accounts = db.list_accounts(start_id=args.account_id)
    if not accounts:
        raise SystemExit(f"Account id={args.account_id} not found")

    acc = accounts[0]
    proxy = acc.proxy or ""
    client = MahojinClient(
        config=config,
        db=db,
        account_id=acc.id,
        email=acc.email,
        proxy=proxy,
        user_agent=acc.user_agent or "Mozilla/5.0",
        accept_language=acc.accept_language,
    )
    try:
        expected = client.address_from_private_key(acc.private_key)
        if not await client.ping():
            print("Session: NOT logged in")
            print(f"Expected wallet from wallets.txt: {expected}")
            print("\nImport Google cookies after browser login:")
            print(f"  py -3 import_cookies.py --account-id {acc.id} --file cookies.txt")
            return

        sess = await client.get_session()
        profile = await client.get_user_profile()
        linked = client._profile_wallet_address(profile)
        print("Session: OK")
        print("User:", sess.get("user"))
        print("Profile wallet:", linked or "(not linked)")
        print("wallets.txt key ->", expected)
        if linked and linked.lower() != expected.lower():
            print("\nMISMATCH: use private key for the wallet you linked in browser.")
        elif linked:
            print("\nWallet matches wallets.txt — wallet-only login should use this address.")
        else:
            print("\nWallet not linked yet. Use google_wallet mode or link in browser.")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
