"""Mahojin HTTP client based on HAR reverse-engineering."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urlparse

from curl_cffi.requests import AsyncSession
from eth_account import Account
from eth_account.messages import encode_defunct
from siwe import SiweMessage

from captcha_solver import TwoCaptchaSolver, fetch_hcaptcha_rqdata
from db_manager import DBManager
from proxy_cluster import ApplicationAuthError, ProxyClusterError

logger = logging.getLogger(__name__)

# Successful browser login (app.mahojin.ai123.har) — NOT full SIWE
DEFAULT_WALLET_SIGN_MESSAGE = "Sign in to Mahojin"


class MahojinClient:
    """
    Endpoints confirmed from HAR:
      - GET  /api/auth/csrf
      - POST /api/auth/signin/google
      - POST /api/auth/signin/wallet
      - GET  /api/auth/session
      - POST /api/auth/session
      - GET  /api/users/me
      - POST /api/user/check-in  {"timezoneOffset": -120}
      - GET  /api/point
      - Dynamic GET  /sdk/{env}/nonce
      - Dynamic POST /sdk/{env}/connect (optional warmup)
      - NextAuth POST /api/auth/signin/wallet + GET /api/auth/callback/wallet
    """

    def __init__(
        self,
        *,
        config: dict[str, Any],
        db: DBManager,
        account_id: int,
        email: str,
        proxy: str,
        user_agent: str,
        accept_language: Optional[str] = None,
    ):
        self.config = config
        self.db = db
        self.account_id = account_id
        self.email = email
        self.proxy = proxy or ""
        self.user_agent = user_agent
        self.accept_language = accept_language

        mahojin_cfg = config["mahojin"]
        self.base_url = mahojin_cfg["base_url"].rstrip("/")
        self.impersonate = mahojin_cfg.get("impersonate", "chrome120")
        self.timezone_offset = mahojin_cfg.get("timezone_offset", -120)

        self.google_cfg = mahojin_cfg.get("google", {})
        self.dynamic_cfg = mahojin_cfg["dynamic"]
        self.wallet_sign_message = mahojin_cfg.get("wallet_sign_message", DEFAULT_WALLET_SIGN_MESSAGE)
        self.hcaptcha_cfg = mahojin_cfg.get("hcaptcha", {})
        self.captcha_cfg = mahojin_cfg.get("captcha", {})
        self.twocaptcha = TwoCaptchaSolver(self.captcha_cfg)
        self.default_auth_mode = mahojin_cfg.get("default_auth_mode", "wallet")
        self._account_hcaptcha_token = ""

        self.session = AsyncSession(impersonate=self.impersonate)
        if self.proxy:
            self.session.proxies = {"http": self.proxy, "https": self.proxy}
        self.session.headers.update(self._default_headers())

        cached = self.db.load_cookies(account_id)
        if cached:
            self.session.cookies.update(cached)

    def _default_headers(self) -> dict[str, str]:
        default_lang = self.config.get("mahojin", {}).get(
            "accept_languages",
            ["sr-RS,sr;q=0.9,en-US;q=0.8,en;q=0.7", "en-US,en;q=0.9"],
        )[0]
        return {
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            "Accept-Language": self.accept_language or default_lang,
            "Origin": self.base_url,
            "Referer": f"{self.base_url}/",
        }

    async def close(self) -> None:
        await self.session.close()

    def _export_mahojin_cookies(self) -> dict[str, str]:
        """Save only app.mahojin.ai cookies (avoid curl_cffi __cf_bm domain conflicts)."""
        cookies: dict[str, str] = {}
        jar = self.session.cookies
        if hasattr(jar, "jar"):
            for cookie in jar.jar:
                domain = cookie.domain or ""
                if "mahojin.ai" in domain:
                    cookies[cookie.name] = cookie.value
            return cookies
        for name in (
            "__Secure-next-auth.session-token",
            "__Host-next-auth.csrf-token",
            "__Secure-next-auth.callback-url",
        ):
            try:
                value = jar.get(name, domain="app.mahojin.ai")
            except Exception:  # noqa: BLE001
                value = jar.get(name)
            if value:
                cookies[name] = value
        return cookies

    def _persist_cookies(self) -> None:
        cookies = self._export_mahojin_cookies()
        if cookies:
            self.db.save_cookies(self.account_id, cookies)

    @staticmethod
    def _ensure_hex_signature(signature: str) -> str:
        return signature if signature.startswith("0x") else f"0x{signature}"

    @staticmethod
    def address_from_private_key(private_key: str) -> str:
        return Account.from_key(private_key).address

    def build_siwe_message(self, address: str, nonce: str) -> str:
        """Dynamic WalletKit tH() format from 1210-*.js (matches browser sign-in)."""
        dynamic = self.dynamic_cfg
        domain = dynamic["siwe_domain"]
        uri = dynamic["siwe_uri"]
        chain_id = int(dynamic["chain_id"])
        blockchain = dynamic.get("siwe_blockchain_name", "Ethereum")
        issued_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        header = f"{domain} wants you to sign in with your {blockchain} account:\n{address}"
        fields = [
            f"URI: {uri}",
            "Version: 1",
            f"Chain ID: {chain_id}",
            f"Nonce: {nonce}",
            f"Issued At: {issued_at}",
        ]
        return f"{header}\n\n\n" + "\n".join(fields)

    @staticmethod
    def _extract_chain_from_message(message: str) -> Optional[str]:
        for line in message.splitlines():
            if line.startswith("Chain ID:"):
                return line.split(":", 1)[1].strip()
        return None

    def _verify_siwe_locally(self, message: str, signature: str, address: str) -> None:
        sig = self._ensure_hex_signature(signature)
        recovered = Account.recover_message(encode_defunct(text=message), signature=sig)
        if recovered.lower() != address.lower():
            raise ApplicationAuthError(
                f"Local SIWE verify failed: recovered {recovered} != {address}"
            )
        try:
            parsed = SiweMessage.from_message(message)
            parsed.verify(sig, domain=self.dynamic_cfg["siwe_domain"])
        except Exception as exc:  # noqa: BLE001
            logger.warning("[%s] siwe library verify note: %s", self.email, exc)
        logger.info("[%s] Local signature OK (message=%r…)", self.email, message[:40])

    async def _inspect_signin_target(self, location: str) -> dict[str, Any]:
        info: dict[str, Any] = {"location": location}
        if not location:
            return info

        url = location if location.startswith("http") else f"{self.base_url}{location}"
        parsed = urlparse(url)
        info["path"] = parsed.path
        query = parse_qs(parsed.query)
        if query:
            info["query"] = {k: v[0] if len(v) == 1 else v for k, v in query.items()}
        if query.get("error"):
            info["nextauth_error"] = query["error"][0]

        if "/api/auth/signin" in parsed.path and "callback" not in parsed.path:
            follow = await self.session.get(url, allow_redirects=False)
            info["probe_status"] = follow.status_code
            info["probe_location"] = follow.headers.get("location", "")
            info["probe_body"] = follow.text[:400]
            probe_loc = follow.headers.get("location", "")
            if probe_loc:
                probe_url = (
                    probe_loc if probe_loc.startswith("http") else f"{self.base_url}{probe_loc}"
                )
                probe_parsed = urlparse(probe_url)
                probe_query = parse_qs(probe_parsed.query)
                if probe_query.get("error"):
                    info["nextauth_error"] = probe_query["error"][0]
            err_resp = await self.session.get(f"{self.base_url}/api/auth/error", allow_redirects=False)
            info["error_endpoint_status"] = err_resp.status_code
            info["error_endpoint_body"] = err_resp.text[:400]
        return info

    def _log_wallet_signin_response(
        self,
        *,
        phase: str,
        status: int,
        headers: Any,
        body: str,
        extra: Optional[dict[str, Any]] = None,
    ) -> None:
        location = headers.get("location", "") if headers else ""
        set_cookie = headers.get("set-cookie", "") if headers else ""
        logger.info(
            "[%s] NextAuth %s: status=%s location=%s set-cookie=%s",
            self.email,
            phase,
            status,
            location[:160] or "-",
            (set_cookie[:120] + "…") if len(set_cookie) > 120 else (set_cookie or "-"),
        )
        if body:
            logger.info("[%s] NextAuth %s body: %s", self.email, phase, body[:500])
        if extra:
            logger.info("[%s] NextAuth %s detail: %s", self.email, phase, extra)

    @staticmethod
    def _http_error(method: str, url: str, status: int, body: str) -> Exception:
        text = body.lower()
        is_app = "mahojin.ai" in url or "dynamicauth.com" in url

        if is_app and status in {400, 401, 403, 409, 422}:
            if status == 403 and any(x in text for x in ("cloudflare", "cf-ray", "captcha")):
                return ProxyClusterError(f"{method} {url} -> {status}: {body[:500]}")
            return ApplicationAuthError(f"{method} {url} -> {status}: {body[:500]}")

        if status in {407, 429, 502, 503, 520, 522}:
            return ProxyClusterError(f"{method} {url} -> {status}: {body[:500]}")

        if is_app:
            return ApplicationAuthError(f"{method} {url} -> {status}: {body[:500]}")
        return ProxyClusterError(f"{method} {url} -> {status}: {body[:500]}")

    async def _request(
        self,
        method: str,
        url: str,
        *,
        expected: Optional[set[int]] = None,
        **kwargs: Any,
    ):
        resp = await self.session.request(method, url, **kwargs)
        if expected is not None and resp.status_code not in expected:
            raise self._http_error(method, url, resp.status_code, resp.text)
        return resp

    async def get_csrf_token(self) -> str:
        resp = await self._request("GET", f"{self.base_url}/api/auth/csrf", expected={200})
        data = resp.json()
        token = data.get("csrfToken")
        if not token:
            raise ApplicationAuthError("CSRF token missing")
        return token

    async def ping(self) -> bool:
        """Validate cached session. Prefer /api/auth/session (HAR), fallback /api/users/me."""
        session_resp = await self._request("GET", f"{self.base_url}/api/auth/session")
        if session_resp.status_code == 200:
            data = session_resp.json()
            if data.get("user"):
                return True
            if data == {}:
                return False

        profile_resp = await self._request("GET", f"{self.base_url}/api/users/me")
        if profile_resp.status_code == 200:
            return True
        if profile_resp.status_code == 401:
            return False
        raise ProxyClusterError(
            f"Session ping unexpected status: session={session_resp.status_code}, "
            f"profile={profile_resp.status_code}"
        )

    async def warmup_wallet_session(self) -> None:
        """Optional pre-auth calls seen in wallet HAR (Dynamic settings + app page)."""
        env_id = self.dynamic_cfg["environment_id"]
        api_base = self.dynamic_cfg["api_base"].rstrip("/")
        await self._request(
            "GET",
            f"{api_base}/sdk/{env_id}/settings",
            params={"sdkVersion": "WalletKit/3.9.5"},
            expected={200},
        )
        await self._request("GET", f"{self.base_url}/workflows", expected={200, 304})
        await self._request("GET", f"{self.base_url}/signin", expected={200, 304})

    async def get_session(self) -> dict[str, Any]:
        resp = await self._request("GET", f"{self.base_url}/api/auth/session", expected={200})
        return resp.json()

    async def refresh_session_cache(self) -> dict[str, Any]:
        csrf = await self.get_csrf_token()
        resp = await self._request(
            "POST",
            f"{self.base_url}/api/auth/session",
            json={"csrfToken": csrf},
            headers={"Content-Type": "application/json"},
            expected={200},
        )
        self._persist_cookies()
        return resp.json()

    async def refresh_google_access_token(self, refresh_token: str) -> dict[str, Any]:
        client_secret = self.google_cfg.get("client_secret")
        client_id = self.google_cfg.get("client_id")
        if not client_secret or not client_id:
            raise ApplicationAuthError(
                "google.client_id and google.client_secret are required for refresh_token exchange"
            )

        resp = await self._request(
            "POST",
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
            expected={200},
        )
        return resp.json()

    async def google_login(self, *, refresh_token: Optional[str], auth_code: Optional[str], oauth_state: Optional[str]) -> None:
        """
        Google OAuth via NextAuth.

        HAR flow:
          1) GET /api/auth/csrf
          2) POST /api/auth/signin/google (csrfToken, callbackUrl, json=true)
          3) Follow Google OAuth redirect
          4) GET /api/auth/callback/google?code=...&state=...
        """
        csrf = await self.get_csrf_token()

        if auth_code and oauth_state:
            callback_url = (
                f"{self.base_url}/api/auth/callback/google?"
                f"{urlencode({'code': auth_code, 'state': oauth_state})}"
            )
            resp = await self._request("GET", callback_url, allow_redirects=True)
            if resp.status_code >= 400:
                raise ApplicationAuthError(f"Google callback failed: {resp.status_code}")
            self._persist_cookies()
            logger.info("[%s] Google OAuth callback completed", self.email)
            return

        signin_resp = await self._request(
            "POST",
            f"{self.base_url}/api/auth/signin/google",
            data={
                "csrfToken": csrf,
                "callbackUrl": f"{self.base_url}/workflows",
                "json": "true",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            expected={200},
        )
        payload = signin_resp.json()
        oauth_url = payload.get("url")
        if not oauth_url:
            raise ApplicationAuthError("Google signin URL was not returned by NextAuth")

        if refresh_token:
            token_data = await self.refresh_google_access_token(refresh_token)
            logger.debug("[%s] Google refresh token exchanged, scopes=%s", self.email, token_data.keys())

        raise ApplicationAuthError(
            "Google browser OAuth (PKCE) requires stored google_auth_code + oauth_state "
            f"or manual capture. NextAuth URL: {oauth_url}"
        )

    def sign_message(self, private_key: str, message: str) -> str:
        signed = Account.sign_message(encode_defunct(text=message), private_key=private_key)
        return signed.signature.hex()

    async def resolve_captcha_token(self, captcha_token: str = "") -> str:
        manual = (
            (captcha_token or "")
            or self._account_hcaptcha_token
            or (self.hcaptcha_cfg.get("token") or "")
        ).strip()
        if manual:
            return manual

        sitekey = self.hcaptcha_cfg.get("sitekey", "")
        if not sitekey:
            raise ApplicationAuthError("mahojin.hcaptcha.sitekey is missing in config.yaml")

        if not self.twocaptcha.enabled:
            raise ApplicationAuthError(
                "hcaptcha token required for wallet login. "
                "Set mahojin.captcha.api_key (2captcha) or mahojin.hcaptcha.token."
            )

        logger.info("[%s] Solving hcaptcha via 2captcha...", self.email)
        rqdata = await fetch_hcaptcha_rqdata(
            self.session,
            sitekey=sitekey,
            host=urlparse(self.base_url).netloc,
            api_version=self.hcaptcha_cfg.get("api_version") or None,
        )
        return await self.twocaptcha.solve_hcaptcha(
            sitekey=sitekey,
            pageurl=f"{self.base_url}/signin",
            proxy=self.proxy,
            user_agent=self.user_agent,
            rqdata=rqdata,
        )

    async def dynamic_connect(self, address: str) -> None:
        """Best-effort Dynamic SDK connect (202) — optional warmup before sign-in."""
        env_id = self.dynamic_cfg["environment_id"]
        api_base = self.dynamic_cfg["api_base"].rstrip("/")
        try:
            await self._request(
                "POST",
                f"{api_base}/sdk/{env_id}/connect",
                json={
                    "address": address,
                    "provider": self.dynamic_cfg.get("wallet_provider", "browserExtension"),
                    "walletName": self.dynamic_cfg.get("wallet_name", "rabby"),
                    "chain": "EVM",
                    "authMode": self.dynamic_cfg.get("auth_mode", "connect-only"),
                },
                headers={"Content-Type": "application/json"},
                expected={200, 202},
            )
        except ApplicationAuthError as exc:
            logger.debug("[%s] Dynamic connect skipped: %s", self.email, exc)

    async def get_dynamic_nonce(self) -> str:
        env_id = self.dynamic_cfg["environment_id"]
        api_base = self.dynamic_cfg["api_base"].rstrip("/")
        resp = await self._request("GET", f"{api_base}/sdk/{env_id}/nonce", expected={200})
        nonce = resp.json().get("nonce")
        if not nonce:
            raise ApplicationAuthError("Dynamic nonce missing")
        return nonce

    async def get_user_profile(self) -> dict[str, Any]:
        resp = await self._request("GET", f"{self.base_url}/api/users/me", expected={200})
        return resp.json()

    async def link_wallet_profile(self, private_key: str) -> str:
        """Link wallet to logged-in Google account (browser: PATCH /api/user/, no captcha)."""
        address = self.address_from_private_key(private_key)
        await self.warmup_wallet_session()
        await self.dynamic_connect(address)

        nonce = await self.get_dynamic_nonce()
        message = self.build_siwe_message(address, nonce)
        signature = self.sign_message(private_key, message)
        self._verify_siwe_locally(message, signature, address)

        resp = await self._request(
            "PATCH",
            f"{self.base_url}/api/user/",
            json={
                "message": message,
                "signature": self._ensure_hex_signature(signature),
                "publicWalletAddress": address,
            },
            headers={"Content-Type": "application/json"},
            expected={200, 201},
        )
        self._persist_cookies()
        logger.info("[%s] Wallet linked to profile: %s", self.email, address)
        if resp.text:
            logger.debug("[%s] link_wallet response: %s", self.email, resp.text[:300])
        return address

    @staticmethod
    def _profile_wallet_address(profile: dict[str, Any]) -> str:
        for key in ("publicWalletAddress", "walletAddress", "wallet_address"):
            value = profile.get(key)
            if value:
                return str(value)
        user = profile.get("user")
        if isinstance(user, dict):
            for key in ("publicWalletAddress", "walletAddress"):
                value = user.get(key)
                if value:
                    return str(value)
        return ""

    async def ensure_wallet_linked(self, private_key: str) -> str:
        profile = await self.get_user_profile()
        address = self.address_from_private_key(private_key)
        linked = self._profile_wallet_address(profile).lower()

        if linked == address.lower():
            logger.info("[%s] Wallet already linked: %s", self.email, address)
            return address

        if linked and linked != address.lower():
            raise ApplicationAuthError(
                f"Google account linked to {linked}, but wallets.txt key is {address}. "
                "Use the private key for the wallet you connected in the browser."
            )

        logger.info("[%s] Linking wallet %s to Google account…", self.email, address)
        return await self.link_wallet_profile(private_key)

    async def nextauth_wallet_callback(
        self,
        *,
        address: str,
        message: str,
        signature: str,
        captcha_token: str,
        referral_id: str = "",
    ) -> None:
        """
        Browser wallet login from HAR (app.mahojin.ai123.har):
          GET /api/auth/csrf → POST /api/auth/callback/wallet
          message = "Sign in to Mahojin", json=true, redirect=true
        """
        hex_sig = self._ensure_hex_signature(signature)
        logger.info(
            "[%s] NextAuth callback/wallet: address=%s message=%r captcha_len=%d sig=%s…",
            self.email,
            address,
            message,
            len(captcha_token),
            hex_sig[:22],
        )

        csrf = await self.get_csrf_token()
        form = {
            "publicWalletAddress": address,
            "signature": hex_sig,
            "message": message,
            "referralId": referral_id,
            "redirect": "true",
            "callbackUrl": "/",
            "captchaToken": captcha_token,
            "csrfToken": csrf,
            "json": "true",
        }
        resp = await self.session.post(
            f"{self.base_url}/api/auth/callback/wallet",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            allow_redirects=False,
        )

        self._log_wallet_signin_response(
            phase="POST callback/wallet",
            status=resp.status_code,
            headers=resp.headers,
            body=resp.text,
        )

        if resp.status_code not in {200, 302, 303, 307}:
            raise ApplicationAuthError(
                f"Wallet callback unexpected status {resp.status_code}: {resp.text[:500]}"
            )

        if resp.status_code == 200:
            try:
                data = resp.json()
            except json.JSONDecodeError:
                data = {}
            if data.get("error"):
                raise ApplicationAuthError(f"Wallet callback error: {data['error']}")
            url = data.get("url", "")
            if url and "/api/auth/signin" in url:
                raise ApplicationAuthError(
                    f"Wallet credentials rejected by NextAuth (url={url}, captcha_len={len(captcha_token)})"
                )
            if url:
                follow = url if url.startswith("http") else f"{self.base_url}{url}"
                await self.session.get(follow, allow_redirects=True)
            return

        location = resp.headers.get("location", "")
        if location and "callback/wallet" not in location and "/api/auth/signin" in location:
            probe = await self._inspect_signin_target(location)
            err = probe.get("nextauth_error") or probe.get("query", {}).get("error")
            raise ApplicationAuthError(
                f"Wallet callback rejected (error={err or 'CredentialsSignin'}, captcha_len={len(captcha_token)})"
            )
        if location:
            await self.session.get(
                location if location.startswith("http") else f"{self.base_url}{location}",
                allow_redirects=True,
            )

    async def nextauth_wallet_signin(
        self,
        *,
        address: str,
        message: str,
        signature: str,
        captcha_token: str,
        referral_id: str = "",
    ) -> None:
        """Browser-equivalent NextAuth credentials flow with redirect follow."""
        hex_sig = self._ensure_hex_signature(signature)
        logger.info(
            "[%s] NextAuth signin/wallet payload: address=%s chain=%s captcha_len=%d sig=%s message_lines=%d",
            self.email,
            address,
            self._extract_chain_from_message(message),
            len(captcha_token),
            hex_sig[:22] + "…",
            len(message.splitlines()),
        )
        logger.debug("[%s] SIWE message:\n%s", self.email, message)

        csrf = await self.get_csrf_token()
        form = {
            "csrfToken": csrf,
            "callbackUrl": f"{self.base_url}/",
            "json": "false",
            "publicWalletAddress": address,
            "signature": hex_sig,
            "message": message,
            "referralId": referral_id,
            "captchaToken": captcha_token,
        }
        resp = await self.session.post(
            f"{self.base_url}/api/auth/signin/wallet",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            allow_redirects=False,
        )

        self._log_wallet_signin_response(
            phase="POST signin/wallet",
            status=resp.status_code,
            headers=resp.headers,
            body=resp.text,
        )

        if resp.status_code not in {200, 302, 303, 307}:
            raise ApplicationAuthError(
                f"Wallet signin unexpected status {resp.status_code}: {resp.text[:500]}"
            )

        location = resp.headers.get("location", "")
        if location:
            probe = await self._inspect_signin_target(location)
            self._log_wallet_signin_response(
                phase="redirect probe",
                status=resp.status_code,
                headers=resp.headers,
                body="",
                extra=probe,
            )
            if "callback/wallet" in location:
                callback_url = location if location.startswith("http") else f"{self.base_url}{location}"
                cb = await self.session.get(callback_url, allow_redirects=True)
                self._log_wallet_signin_response(
                    phase="GET callback/wallet",
                    status=cb.status_code,
                    headers=cb.headers,
                    body=getattr(cb, "text", "")[:500],
                )
                return

            if "/api/auth/signin" in location:
                err = probe.get("nextauth_error") or probe.get("query", {}).get("error")
                hint = ""
                if err and "not registered" in str(err).lower():
                    hint = " — кошелёк не зарегистрирован для wallet-login"
                elif err == "CredentialsSignin" or not err:
                    hint = (
                        " — проверьте: 1) private key = тот же адрес что привязали через Google, "
                        "2) captcha token валиден (вставьте из браузера в mahojin.hcaptcha.token)"
                    )
                raise ApplicationAuthError(
                    "Wallet credentials rejected by NextAuth "
                    f"(error={err or 'CredentialsSignin'}, chain={self._extract_chain_from_message(message)}, "
                    f"captcha_len={len(captcha_token)}){hint}"
                )

        data: dict[str, Any] = {}
        try:
            data = resp.json()
        except json.JSONDecodeError:
            pass

        if data.get("error"):
            raise ApplicationAuthError(f"Wallet login failed: {data['error']}")

        callback_url = data.get("url", "")
        if callback_url:
            probe = await self._inspect_signin_target(callback_url)
            self._log_wallet_signin_response(
                phase="json url probe",
                status=resp.status_code,
                headers=resp.headers,
                body="",
                extra=probe,
            )
            if "callback/wallet" in callback_url:
                cb = await self.session.get(
                    callback_url if callback_url.startswith("http") else f"{self.base_url}{callback_url}",
                    allow_redirects=True,
                )
                self._log_wallet_signin_response(
                    phase="GET callback/wallet (json)",
                    status=cb.status_code,
                    headers=cb.headers,
                    body=getattr(cb, "text", "")[:500],
                )
                return

            if "/api/auth/signin" in callback_url:
                err = probe.get("nextauth_error") or probe.get("query", {}).get("error")
                raise ApplicationAuthError(
                    "Wallet credentials rejected by NextAuth "
                    f"(error={err or 'unknown'}, chain={self._extract_chain_from_message(message)}, "
                    f"captcha_len={len(captcha_token)}, url={callback_url})"
                )

    async def wallet_login(
        self,
        private_key: str,
        *,
        referral_id: str = "",
        captcha_token: str = "",
    ) -> str:
        """
        Wallet-only auth (HAR app.mahojin.ai123.har):
          1) Dynamic warmup + connect
          2) Sign personal message "Sign in to Mahojin"
          3) Solve hcaptcha
          4) POST /api/auth/callback/wallet (json=true, redirect=true)
        """
        await self.warmup_wallet_session()

        address = self.address_from_private_key(private_key)
        await self.dynamic_connect(address)

        message = self.wallet_sign_message
        signature = self.sign_message(private_key, message)
        self._verify_siwe_locally(message, signature, address)

        captcha = await self.resolve_captcha_token(captcha_token)
        if not captcha:
            raise ApplicationAuthError("hcaptcha token is empty after solve attempt")

        await self.nextauth_wallet_callback(
            address=address,
            message=message,
            signature=signature,
            captcha_token=captcha,
            referral_id=referral_id,
        )

        self._persist_cookies()
        session = await self.get_session()
        if not session.get("user"):
            raise ApplicationAuthError("Wallet login completed but session.user is empty")

        logger.info("[%s] Wallet login OK (%s)", self.email, address)
        return address

    async def wallet_sign(
        self,
        private_key: str,
        *,
        referral_id: str = "",
        captcha_token: str = "",
    ) -> str:
        """Backward-compatible alias for wallet_login."""
        return await self.wallet_login(
            private_key,
            referral_id=referral_id,
            captcha_token=captcha_token,
        )

    async def load_or_login(
        self,
        *,
        private_key: str,
        auth_mode: Optional[str] = None,
        google_refresh_token: Optional[str] = None,
        google_auth_code: Optional[str] = None,
        oauth_state: Optional[str] = None,
    ) -> bool:
        mode = auth_mode or self.default_auth_mode

        if await self.ping():
            logger.info("[%s] Session restored from cache — captcha skipped", self.email)
            return True

        if mode == "wallet":
            logger.info("[%s] Session expired — wallet-only login", self.email)
            await self.wallet_login(private_key)
        elif mode == "google_wallet":
            logger.info("[%s] Session expired — Google account + wallet link", self.email)
            if await self.ping():
                await self.ensure_wallet_linked(private_key)
            elif google_auth_code and oauth_state:
                await self.google_login(
                    refresh_token=google_refresh_token,
                    auth_code=google_auth_code,
                    oauth_state=oauth_state,
                )
                await self.ensure_wallet_linked(private_key)
            else:
                raise ApplicationAuthError(
                    "google_wallet: войдите через Google в браузере и импортируйте cookies:\n"
                    "  py -3 import_cookies.py --account-id <id> --file cookies.txt\n"
                    "Затем снова запустите main.py — кошелёк привяжется через PATCH /api/user/."
                )
        else:
            raise ApplicationAuthError(f"Unknown auth_mode: {mode}")

        self._persist_cookies()

        if not await self.ping():
            raise ApplicationAuthError("Login finished but session is still unauthorized")

        return True

    async def check_in(self) -> dict[str, Any]:
        """
        Daily check-in from HAR:
          POST /api/user/check-in
          body: {"timezoneOffset": -120}
          success response example: {"amount": 50}
        """
        resp = await self._request(
            "POST",
            f"{self.base_url}/api/user/check-in",
            json={"timezoneOffset": self.timezone_offset},
            headers={"Content-Type": "application/json", "Referer": f"{self.base_url}/maho-point"},
            expected={200, 400, 409, 422},
        )

        data: dict[str, Any]
        try:
            data = resp.json()
        except json.JSONDecodeError:
            data = {"raw": resp.text}

        text_blob = json.dumps(data).lower()
        if resp.status_code == 200:
            amount = data.get("amount")
            if amount is not None:
                logger.info("[%s] Check-in success (+%s MAHO)", self.email, amount)
            else:
                logger.info("[%s] Check-in success: %s", self.email, data)
            return data

        if any(x in text_blob for x in ("already", "checked", "today")):
            logger.info("[%s] Already checked in today", self.email)
            return {"status": "already_checked", **data}

        if resp.status_code in {400, 409, 422}:
            logger.info("[%s] Check-in skipped/already done: %s", self.email, data)
            return {"status": "already_checked", **data}

        raise ApplicationAuthError(f"Check-in failed ({resp.status_code}): {data}")

    async def get_points(self) -> dict[str, Any]:
        resp = await self._request("GET", f"{self.base_url}/api/point", expected={200})
        return resp.json()
