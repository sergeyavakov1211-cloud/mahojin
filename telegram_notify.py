"""Telegram Bot API notifications for Mahojin runner."""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from typing import Optional

from curl_cffi.requests import AsyncSession

from db_manager import Account

logger = logging.getLogger(__name__)

_PROXY_AUTH_RE = re.compile(r"(://)([^:@/]+):([^@/]+)@")


def mask_proxy(proxy: str, *, mask_auth: bool = True) -> str:
    if not proxy or not mask_auth:
        return proxy or "—"
    return _PROXY_AUTH_RE.sub(r"\1\2:***@", proxy)


def wallet_label(account: Account) -> str:
    return (account.wallet_address or account.email or f"id={account.id}").strip()


@dataclass
class RunSummary:
    task1_done: bool = False
    task1_accounts: int = 0
    total_in_run: int = 0
    wallets_ok: int = 0
    wallets_fail: int = 0
    wallets_skipped: int = 0
    tasks_ok: int = 0
    tasks_fail: int = 0
    resume_from: Optional[int] = None
    failed_accounts: list[tuple[str, str, str]] = field(default_factory=list)


class TelegramNotifier:
    def __init__(self, config: dict):
        tg = config.get("telegram", {})
        self.enabled = bool(tg.get("enabled", False))
        self.notify_per_account = bool(tg.get("notify_per_account", True))
        self.notify_summary = bool(tg.get("notify_summary", True))
        self.mask_proxy_auth = bool(tg.get("mask_proxy_auth", True))
        self.bot_token = (tg.get("bot_token") or os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
        self.chat_id = str(tg.get("chat_id") or os.getenv("TELEGRAM_CHAT_ID") or "").strip()

        if self.enabled and (not self.bot_token or not self.chat_id):
            logger.warning(
                "telegram.enabled=true, но нет bot_token/chat_id "
                "(config или TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)"
            )
            self.enabled = False

    async def _send(self, text: str) -> None:
        if not self.enabled:
            return
        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": text[:4096],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        try:
            async with AsyncSession() as session:
                resp = await session.post(url, json=payload, timeout=30)
                if resp.status_code != 200:
                    logger.warning("Telegram API %s: %s", resp.status_code, resp.text[:200])
        except Exception as exc:  # noqa: BLE001
            logger.warning("Telegram send failed: %s", exc)

    async def pool_error(self, message: str) -> None:
        if not self.enabled:
            return
        await self._send(f"❌ {_html(message[:500])}")

    async def task1_done(self, accounts_count: int) -> None:
        if not self.enabled:
            return
        await self._send(f"❌ <b>Task 1</b> {_html(message[:500])}")
        if not self.enabled or not self.notify_summary:
            return
        await self._send(
            f"<b>Mahojin</b> — Task 1\n"
            f"Синхронизация БД: <b>{accounts_count}</b> аккаунт(ов) в пуле"
        )

    async def account_ok(self, account: Account, proxy: str) -> None:
        if not self.enabled or not self.notify_per_account:
            return
        w = _html(wallet_label(account))
        p = _html(mask_proxy(proxy, mask_auth=self.mask_proxy_auth))
        await self._send(
            f"✅ <b>Успех</b>\n"
            f"Кошелёк: <code>{w}</code>\n"
            f"Прокси: <code>{p}</code>"
        )

    async def account_fail(
        self,
        account: Account,
        proxy: str,
        *,
        reason: str,
        kind: str = "ошибка",
    ) -> None:
        if not self.enabled or not self.notify_per_account:
            return
        w = _html(wallet_label(account))
        p = _html(mask_proxy(proxy, mask_auth=self.mask_proxy_auth))
        err = _html((reason or "неизвестно")[:500])
        await self._send(
            f"❌ <b>{_html(kind)}</b>\n"
            f"Кошелёк: <code>{w}</code>\n"
            f"Прокси: <code>{p}</code>\n"
            f"Причина: {err}"
        )

    async def run_summary(self, summary: RunSummary) -> None:
        if not self.enabled or not self.notify_summary:
            return

        t1 = (
            f"Task 1: {'✅' if summary.task1_done else '⏭'} "
            f"({summary.task1_accounts} в БД)\n"
            if summary.task1_done or summary.task1_accounts
            else ""
        )

        lines = [
            "<b>Mahojin — итог прогона</b>",
            t1.rstrip(),
            f"Кошельки: ✅ {summary.wallets_ok} / ❌ {summary.wallets_fail}"
            + (f" / пропущено {summary.wallets_skipped}" if summary.wallets_skipped else ""),
            f"Задачи (check-in): ✅ {summary.tasks_ok} / ❌ {summary.tasks_fail}",
            f"Всего в прогоне: {summary.total_in_run}",
        ]
        if summary.resume_from:
            lines.append(f"Resume: <code>py -3 main.py --resume-from {summary.resume_from}</code>")

        if summary.failed_accounts:
            lines.append("\n<b>Не отработали:</b>")
            for wallet, proxy, err in summary.failed_accounts[:15]:
                lines.append(
                    f"• <code>{_html(wallet)}</code>\n"
                    f"  прокси: <code>{_html(mask_proxy(proxy, mask_auth=self.mask_proxy_auth))}</code>\n"
                    f"  {_html(err[:120])}"
                )
            if len(summary.failed_accounts) > 15:
                lines.append(f"… ещё {len(summary.failed_accounts) - 15}")

        await self._send("\n".join(line for line in lines if line))


def _html(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
