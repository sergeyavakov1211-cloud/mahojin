"""Mahojin multi-account runner and database manager."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path
from typing import Optional

from db_manager import Account, AccountStatus, AuthMode, DBManager, init_db_manager, load_config
from db_menu import run_db_menu
from mahojin_api import MahojinClient
from proxy_cluster import ProxyClusterManager, cluster_run
from session_loader import apply_account_session_files, account_hcaptcha_token
from telegram_notify import RunSummary, TelegramNotifier, wallet_label

logger = logging.getLogger("mahojin")


async def process_account_modules(
    account: Account,
    proxy: str,
    config: dict,
    db: DBManager,
) -> None:
    if not account.private_key:
        raise RuntimeError("private_key is missing in DB")

    auth_mode = account.auth_mode or AuthMode.WALLET

    client = MahojinClient(
        config=config,
        db=db,
        account_id=account.id,
        email=account.email,
        proxy=proxy,
        user_agent=account.user_agent or "Mozilla/5.0",
        accept_language=account.accept_language,
    )
    client._account_hcaptcha_token = account_hcaptcha_token(account.id, config)

    try:
        apply_account_session_files(db, account.id, config)
        await client.load_or_login(
            private_key=account.private_key,
            auth_mode=auth_mode,
            google_refresh_token=account.google_refresh_token
            if auth_mode == AuthMode.GOOGLE_WALLET
            else None,
            google_auth_code=account.google_auth_code
            if auth_mode == AuthMode.GOOGLE_WALLET
            else None,
            oauth_state=account.oauth_state if auth_mode == AuthMode.GOOGLE_WALLET else None,
        )

        await client.check_in()

        points = await client.get_points()
        logger.info("[%s] mode=%s points=%s", account.email, auth_mode, points)

        db.set_status(account.id, AccountStatus.ACTIVE, None)
    finally:
        await client.close()


async def run_report(*, config_path: str) -> int:
    """Fetch points/check-in status for all accounts (uses saved cookies if any)."""
    config = load_config(config_path)
    db = init_db_manager(config)
    accounts = db.list_accounts(start_id=1)
    if not accounts:
        print("No accounts in DB — run: py -3 main.py")
        return 1

    print(f"{'ID':<4} {'Wallet':<44} {'Status':<8} {'Session':<8} {'Points':<12} {'Check-in'}")
    print("-" * 100)

    for acc in accounts:
        apply_account_session_files(db, acc.id, config)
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
        session_ok = "no"
        points_str = "-"
        checkin_str = "-"
        try:
            if await client.ping():
                session_ok = "yes"
                pts = await client.get_points()
                points_str = str(pts.get("point", pts.get("points", pts)))
                try:
                    chk = await client.check_in()
                    checkin_str = str(chk.get("amount", chk.get("status", chk)))
                except Exception as exc:  # noqa: BLE001
                    checkin_str = f"err: {exc}"[:40]
            else:
                session_ok = "no"
        except Exception as exc:  # noqa: BLE001
            session_ok = f"err"
            points_str = str(exc)[:30]
        finally:
            await client.close()

        wallet = acc.wallet_address or acc.email
        err = (acc.last_error or "")[:50]
        print(
            f"{acc.id:<4} {wallet:<44} {acc.status:<8} {session_ok:<8} {points_str:<12} {checkin_str}"
        )
        if err and acc.status == AccountStatus.DROPPED:
            print(f"     error: {err}")

    sessions = Path(config.get("paths", {}).get("sessions", "data/sessions"))
    print()
    print(f"Cookies: положите JSON в {sessions}/<id>.json после входа в Google в браузере")
    return 0


async def run_checkin(*, config_path: str, resume_from: int = 1) -> int:
    config = load_config(config_path)
    db = init_db_manager(config)
    tg = TelegramNotifier(config)
    summary = RunSummary(total_in_run=0)

    # Task 1: generate / replace accounts from data files (skip on resume mid-run)
    if resume_from <= 1:
        try:
            created = db.task1_generate_accounts(config)
            summary.task1_done = True
            summary.task1_accounts = created
            logger.info("Task 1 complete: %s account(s) in DB", created)
            await tg.task1_done(created)
        except ValueError as exc:
            logger.error("Task 1 failed: %s", exc)
            await tg.task1_error(str(exc))
            return 1
    else:
        logger.info("Task 1 skipped (--resume-from %s)", resume_from)
        summary.task1_accounts = len(db.list_accounts(start_id=1))

    proxies = db.list_proxies(config)
    if not proxies:
        logger.error("Proxy pool is empty — fill data/proxies.txt")
        await tg.pool_error("Пул прокси пуст — заполните data/proxies.txt")
        return 1

    proxy_manager = ProxyClusterManager(proxies)
    accounts = db.list_accounts(start_id=resume_from)
    summary.total_in_run = len(accounts)

    if not accounts:
        logger.error("No accounts in DB (start_id=%s)", resume_from)
        return 1

    cluster_cfg = config.get("cluster", {})
    concurrency = int(cluster_cfg.get("concurrency", 1))
    stats_lock = asyncio.Lock()

    async def worker(account: Account, proxy: str) -> None:
        await process_account_modules(account, proxy, config, db)

    async def on_account_done(
        account: Account,
        proxy: str,
        outcome: str,
        error: Optional[str],
    ) -> None:
        async with stats_lock:
            if outcome == "ok":
                summary.wallets_ok += 1
                summary.tasks_ok += 1
            elif outcome == "skipped":
                summary.wallets_skipped += 1
            else:
                summary.wallets_fail += 1
                summary.tasks_fail += 1
                kind = {
                    "dropped": "сброшен (ручная правка)",
                    "error": "ошибка",
                    "failed": "не выполнено",
                }.get(outcome, outcome)
                summary.failed_accounts.append((wallet_label(account), proxy, error or kind))

        if outcome == "ok":
            await tg.account_ok(account, proxy)
        elif outcome != "skipped":
            kind = {
                "dropped": "сброшен (ручная правка)",
                "error": "ошибка",
                "failed": "не выполнено",
            }.get(outcome, outcome)
            await tg.account_fail(account, proxy, reason=error or kind, kind=kind)

    run_kw = dict(
        max_retries=int(cluster_cfg.get("max_retries", 3)),
        base_delay=float(cluster_cfg.get("base_delay_sec", 2)),
        max_delay=float(cluster_cfg.get("max_delay_sec", 30)),
        on_account_done=on_account_done,
    )

    if concurrency <= 1:
        success, dropped, skipped, resume_hint = await cluster_run(
            accounts,
            db,
            proxy_manager,
            worker,
            **run_kw,
        )
    else:
        semaphore = asyncio.Semaphore(concurrency)
        success = dropped = skipped = 0
        resume_hint: Optional[int] = None

        async def guarded(account: Account) -> None:
            nonlocal success, dropped, skipped, resume_hint
            async with semaphore:
                proxy = account.proxy or proxy_manager.next_proxy()
                s, d, sk, hint = await cluster_run(
                    [account],
                    db,
                    proxy_manager,
                    worker,
                    **run_kw,
                )
                success += s
                dropped += d
                skipped += sk
                if hint is not None:
                    resume_hint = hint

        await asyncio.gather(*(guarded(acc) for acc in accounts))

    summary.resume_from = resume_hint
    await tg.run_summary(summary)

    logger.info(
        "Done: wallets ok=%s fail=%s skipped=%s | tasks ok=%s fail=%s",
        summary.wallets_ok,
        summary.wallets_fail,
        summary.wallets_skipped,
        summary.tasks_ok,
        summary.tasks_fail,
    )
    if resume_hint:
        logger.info("Resume with: python main.py --resume-from %s", resume_hint)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Mahojin — check-in runner и управление БД",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:
  python main.py              Task 1: sync DB + check-in
  python main.py db           ручное управление БД
  py -3 import_har.py C:\\path\\file.har --account-id 1   импорт cookies из HAR
  py -3 import_har.py file.har --analyze-only             разбор HAR без импорта
        """,
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument(
        "--resume-from",
        type=int,
        default=1,
        help="Start from account id (default: 1)",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["db", "report"],
        help="'db' — БД; 'report' — статус и очки без Task 1",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "db":
        run_db_menu(args.config)
        return

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )

    if args.command == "report":
        sys.exit(asyncio.run(run_report(config_path=args.config)))

    exit_code = asyncio.run(
        run_checkin(config_path=args.config, resume_from=max(1, args.resume_from))
    )
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
