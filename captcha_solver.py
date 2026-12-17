"""2captcha hCaptcha solver for Mahojin wallet login."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any, Optional
from urllib.parse import urlparse

from curl_cffi.requests import AsyncSession

from proxy_cluster import ApplicationAuthError

logger = logging.getLogger(__name__)

IN_URL = "https://2captcha.com/in.php"
RES_URL = "https://2captcha.com/res.php"
HCAPTCHA_CONFIG_URL = "https://api.hcaptcha.com/checksiteconfig"
# Fallback; browser may use newer hash (see HAR app.mahojin.ai123.har)
HCAPTCHA_API_VERSION_DEFAULT = "be2fb915d274e0153a2483e68ec5703d502b9d3d"

# One hcaptcha solve at a time — avoids parallel timeouts and balance waste
_CAPTCHA_LOCK = asyncio.Lock()


async def fetch_hcaptcha_rqdata(
    session: AsyncSession,
    *,
    sitekey: str,
    host: str,
    api_version: Optional[str] = None,
) -> str:
    """Fetch hCaptcha rqdata (c.req) required for modern invisible hCaptcha."""
    version = api_version or HCAPTCHA_API_VERSION_DEFAULT
    resp = await session.get(
        HCAPTCHA_CONFIG_URL,
        params={
            "v": version,
            "host": host,
            "sitekey": sitekey,
            "sc": "1",
            "swa": "1",
            "spst": "1",
        },
    )
    if resp.status_code != 200:
        logger.warning("hcaptcha checksiteconfig failed: HTTP %s", resp.status_code)
        return ""

    body = resp.json()
    c = body.get("c") or {}
    req = str(c.get("req") or "")
    if req:
        logger.info(
            "hcaptcha rqdata fetched (%d chars, type=%s)",
            len(req),
            c.get("type", "?"),
        )
    else:
        logger.warning("hcaptcha checksiteconfig returned no c.req")
    return req


class TwoCaptchaSolver:
    def __init__(self, cfg: dict[str, Any]):
        self.api_key = (
            (cfg.get("api_key") or "")
            or os.getenv("TWOCAPTCHA_API_KEY", "")
            or os.getenv("CAPTCHA_API_KEY", "")
        ).strip()
        self.timeout_sec = int(cfg.get("timeout_sec", 180))
        self.poll_interval_sec = float(cfg.get("poll_interval_sec", 3))
        self.use_proxy = bool(cfg.get("use_proxy", False))
        self.max_attempts = int(cfg.get("max_attempts", 2))

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    async def solve_hcaptcha(
        self,
        *,
        sitekey: str,
        pageurl: str,
        proxy: Optional[str] = None,
        user_agent: Optional[str] = None,
        rqdata: Optional[str] = None,
    ) -> str:
        if not self.api_key:
            raise ApplicationAuthError(
                "2captcha api_key missing — set mahojin.captcha.api_key or TWOCAPTCHA_API_KEY"
            )

        host = urlparse(pageurl).netloc or "app.mahojin.ai"

        session = AsyncSession(impersonate="chrome120")
        try:
            async with _CAPTCHA_LOCK:
                last_err: Optional[Exception] = None
                for attempt in range(1, self.max_attempts + 1):
                    data_token = (rqdata or "").strip()
                    if not data_token:
                        data_token = await fetch_hcaptcha_rqdata(
                            session,
                            sitekey=sitekey,
                            host=host,
                            api_version=None,
                        )

                    payload: dict[str, str] = {
                        "key": self.api_key,
                        "method": "hcaptcha",
                        "sitekey": sitekey,
                        "pageurl": pageurl,
                        "json": "1",
                        "invisible": "1",
                        "enterprise": "1",
                    }
                    if data_token:
                        payload["data"] = data_token
                    if proxy and self.use_proxy:
                        payload["proxy"] = proxy
                        payload["proxytype"] = "HTTP"
                    if user_agent:
                        payload["userAgent"] = user_agent

                    try:
                        return await self._solve_hcaptcha_locked(
                            session, payload=payload, sitekey=sitekey, pageurl=pageurl
                        )
                    except ApplicationAuthError as exc:
                        last_err = exc
                        msg = str(exc).lower()
                        retryable = any(
                            x in msg
                            for x in (
                                "unsolvable",
                                "could not solve",
                                "workers could not",
                                "timeout",
                            )
                        )
                        if not retryable or attempt >= self.max_attempts:
                            raise
                        logger.warning(
                            "2captcha attempt %d/%d failed (%s), retrying…",
                            attempt,
                            self.max_attempts,
                            exc,
                        )
                        rqdata = None
                        await asyncio.sleep(3)
                raise last_err or ApplicationAuthError("2captcha failed")
        finally:
            await session.close()

    async def _solve_hcaptcha_locked(
        self,
        session: AsyncSession,
        *,
        payload: dict[str, str],
        sitekey: str,
        pageurl: str,
    ) -> str:
        submit = await session.post(IN_URL, data=payload)
        data = submit.json()
        if data.get("status") != 1:
            raise ApplicationAuthError(
                f"2captcha submit failed: {data.get('error_text') or data.get('request')}"
            )

        task_id = str(data["request"])
        logger.info("2captcha hcaptcha task created: %s (sitekey=%s)", task_id, sitekey[:8])

        started = time.monotonic()
        deadline = started + self.timeout_sec
        polls = 0
        while time.monotonic() < deadline:
            await asyncio.sleep(self.poll_interval_sec)
            polls += 1
            poll = await session.get(
                RES_URL,
                params={
                    "key": self.api_key,
                    "action": "get",
                    "id": task_id,
                    "json": "1",
                },
            )
            result = poll.json()
            if result.get("status") == 1:
                token = str(result["request"])
                elapsed = time.monotonic() - started
                logger.info("2captcha hcaptcha solved in ~%.0fs (task %s)", elapsed, task_id)
                return token

            err = str(result.get("request", ""))
            if err != "CAPCHA_NOT_READY":
                raise ApplicationAuthError(
                    f"2captcha poll failed: {result.get('error_text') or err}"
                )

        raise ApplicationAuthError(
            f"2captcha timeout after {self.timeout_sec}s ({polls} polls, task {task_id})"
        )
