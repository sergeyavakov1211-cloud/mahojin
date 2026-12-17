"""Quick wallet login test for one account."""
import asyncio
import logging
import yaml

from curl_cffi.requests.exceptions import ProxyError

from db_manager import init_db_manager
from mahojin_api import MahojinClient

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")


async def try_login(config, db, acc, proxy: str) -> bool:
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
        ok = await client.load_or_login(private_key=acc.private_key, auth_mode="wallet")
        print("load_or_login:", ok, "proxy:", proxy or "direct")
        sess = await client.get_session()
        print("session user:", sess.get("user"))
        if sess.get("user"):
            chk = await client.check_in()
            print("check-in:", chk)
            pts = await client.get_points()
            print("points:", pts)
        return ok
    finally:
        await client.close()


async def main():
    with open("config.yaml", encoding="utf-8") as f:
        config = yaml.safe_load(f)
    db = init_db_manager(config)
    db.task1_generate_accounts(config)
    acc = db.list_accounts(start_id=1)[0]

    candidates = []
    if acc.proxy:
        candidates.append(acc.proxy)
    for line in open("data/proxies.txt", encoding="utf-8"):
        p = line.strip()
        if p and p not in candidates:
            candidates.append(p)
    candidates.append("")

    for proxy in candidates:
        try:
            if await try_login(config, db, acc, proxy):
                return
        except ProxyError as exc:
            logging.warning("Proxy failed (%s): %s", proxy or "direct", exc)
            continue


asyncio.run(main())
