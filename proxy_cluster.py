"""Residential proxy rotation and cluster-resilient account runner."""

from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable, Iterable, Optional, TypeVar

from curl_cffi import requests as curl_requests
from tenacity import AsyncRetrying, retry_if_exception_type, stop_after_attempt, wait_exponential

from db_manager import Account, AccountStatus, DBManager

logger = logging.getLogger(__name__)

T = TypeVar("T")


class ProxyClusterError(Exception):
    pass


class ProxyAuthError(ProxyClusterError):
    pass


class ApplicationAuthError(Exception):
    """Google / wallet / captcha errors — account-level, not proxy-level."""


class ProxyClusterManager:
    def __init__(self, proxies: Iterable[str]):
        self._proxies = [p.strip() for p in proxies if p.strip()]
        self._blocked: set[str] = set()
        self._cursor = 0

        if not self._proxies:
            raise ValueError("Proxy pool is empty")

    @classmethod
    def from_file(cls, path: str) -> "ProxyClusterManager":
        from pathlib import Path

        lines = Path(path).read_text(encoding="utf-8").splitlines()
        return cls(lines)

    @property
    def available(self) -> list[str]:
        return [p for p in self._proxies if p not in self._blocked]

    def block(self, proxy: str) -> None:
        if proxy:
            self._blocked.add(proxy)
            logger.warning("Proxy blocked for session: %s", proxy)

    def next_proxy(self, current: Optional[str] = None) -> str:
        candidates = self.available
        if not candidates:
            raise ProxyClusterError("No available proxies left in cluster")

        if current and current in candidates and len(candidates) > 1:
            idx = candidates.index(current)
            return candidates[(idx + 1) % len(candidates)]

        proxy = candidates[self._cursor % len(candidates)]
        self._cursor += 1
        return proxy

    def is_proxy_error(self, exc: Exception) -> bool:
        if isinstance(exc, ApplicationAuthError):
            return False

        if isinstance(exc, ProxyClusterError):
            text = str(exc).lower()
            auth_markers = (
                "401",
                "400",
                "422",
                "authorization header",
                "captcha",
                "session.user",
                "credentials rejected",
                "csrf",
            )
            if any(marker in text for marker in auth_markers):
                return False
            return True

        text = str(exc).lower()
        markers = (
            "403",
            "407",
            "520",
            "522",
            "proxy",
            "timeout",
            "connection",
            "curl",
            "tls",
        )
        return any(marker in text for marker in markers)


ProcessFn = Callable[[Account, str], Awaitable[None]]
AccountDoneFn = Callable[[Account, str, str, Optional[str]], Awaitable[None]]


async def cluster_run(
    accounts: list[Account],
    db: DBManager,
    proxy_manager: ProxyClusterManager,
    process_account: ProcessFn,
    *,
    max_retries: int = 3,
    base_delay: float = 2.0,
    max_delay: float = 30.0,
    on_account_done: Optional[AccountDoneFn] = None,
) -> tuple[int, int, int, Optional[int]]:
    """
    Run accounts sequentially with proxy failover.

    Returns: (success_count, dropped_count, skipped_count, resume_from_id)
    """
    success = 0
    dropped = 0
    skipped = 0
    resume_from: Optional[int] = None

    async def _notify(
        account: Account,
        proxy: str,
        outcome: str,
        error: Optional[str] = None,
    ) -> None:
        if on_account_done:
            await on_account_done(account, proxy, outcome, error)

    for account in accounts:
        if account.status == AccountStatus.DROPPED:
            logger.info("[%s] skipped (status=dropped)", account.email)
            skipped += 1
            await _notify(account, account.proxy or "", "skipped", account.last_error)
            continue

        current_proxy = account.proxy or proxy_manager.next_proxy()
        attempt = 0
        completed = False

        while attempt < max_retries and not completed:
            attempt += 1
            try:
                async for attempt_state in AsyncRetrying(
                    stop=stop_after_attempt(1),
                    wait=wait_exponential(multiplier=base_delay, min=base_delay, max=max_delay),
                    retry=retry_if_exception_type(ProxyClusterError),
                    reraise=True,
                ):
                    with attempt_state:
                        logger.info(
                            "[%s] Module start (attempt %s/%s, proxy=%s)",
                            account.email,
                            attempt,
                            max_retries,
                            current_proxy,
                        )
                        await process_account(account, current_proxy)
                        completed = True
                        success += 1
                        await _notify(account, current_proxy, "ok")

            except ApplicationAuthError as exc:
                dropped += 1
                resume_from = account.id + 1
                db.set_status(account.id, AccountStatus.DROPPED, str(exc))
                await _notify(account, current_proxy, "dropped", str(exc))
                logger.error(
                    "[%s] DROPPED — manual action required: %s. Resume: python main.py --resume-from %s",
                    account.email,
                    exc,
                    resume_from,
                )
                break

            except (curl_requests.errors.CurlError, ProxyClusterError, ProxyAuthError, OSError) as exc:
                if proxy_manager.is_proxy_error(exc):
                    proxy_manager.block(current_proxy)
                    current_proxy = proxy_manager.next_proxy(current_proxy)
                    db.rotate_proxy(account.id, current_proxy)
                    logger.warning(
                        "[%s] Proxy/network failure: %s -> switching proxy, restart Module 1",
                        account.email,
                        exc,
                    )
                    await asyncio.sleep(min(base_delay * attempt, max_delay))
                    continue

                db.set_status(account.id, AccountStatus.ERROR, str(exc))
                resume_from = account.id
                await _notify(account, current_proxy, "error", str(exc))
                logger.exception("[%s] Unexpected network error", account.email)
                break

            except Exception as exc:  # noqa: BLE001
                if proxy_manager.is_proxy_error(exc):
                    proxy_manager.block(current_proxy)
                    current_proxy = proxy_manager.next_proxy(current_proxy)
                    db.rotate_proxy(account.id, current_proxy)
                    logger.warning("[%s] Retriable error: %s", account.email, exc)
                    await asyncio.sleep(min(base_delay * attempt, max_delay))
                    continue

                db.set_status(account.id, AccountStatus.ERROR, str(exc))
                resume_from = account.id
                await _notify(account, current_proxy, "error", str(exc))
                logger.exception("[%s] Fatal error", account.email)
                break

        if not completed and account.status != AccountStatus.DROPPED:
            refreshed = db.get_account(account.id)
            if refreshed and refreshed.status != AccountStatus.DROPPED:
                logger.error("[%s] Failed after %s attempts", account.email, max_retries)
                await _notify(
                    account,
                    current_proxy,
                    "failed",
                    f"не выполнено после {max_retries} попыток",
                )

    return success, dropped, skipped, resume_from
