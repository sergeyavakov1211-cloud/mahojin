"""SQLAlchemy models and database helpers for Mahojin accounts."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml
from eth_account import Account as EthAccount
from sqlalchemy import DateTime, Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from db_crypto import SENSITIVE_FIELDS, FieldCrypto, load_field_crypto
from paths import resolve_path, resolve_sqlite_url

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


class AccountStatus:
    ACTIVE = "active"
    DROPPED = "dropped"
    ERROR = "error"


class AuthMode:
    WALLET = "wallet"
    GOOGLE_WALLET = "google_wallet"

    ALL = {WALLET, GOOGLE_WALLET}


class Account(Base):
    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    auth_mode: Mapped[str] = mapped_column(String(32), default=AuthMode.WALLET, index=True)
    google_refresh_token: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    google_auth_code: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    oauth_state: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    private_key: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    proxy: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    accept_language: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    session_cookies: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    wallet_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default=AccountStatus.ACTIVE, index=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class DBManager:
    def __init__(self, database_url: str, *, crypto: Optional[FieldCrypto] = None):
        resolve_path("data").mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(database_url, future=True)
        self.SessionLocal = sessionmaker(bind=self.engine, expire_on_commit=False)
        self._crypto = crypto

    def _encrypt_field(self, value: Optional[str]) -> Optional[str]:
        if not self._crypto or value is None:
            return value
        return self._crypto.encrypt_optional(value)

    def _decrypt_field(self, value: Optional[str]) -> Optional[str]:
        if not self._crypto or value is None:
            return value
        return self._crypto.decrypt_optional(value)

    def _encrypt_account_fields(self, account: Account) -> None:
        for name in SENSITIVE_FIELDS:
            setattr(account, name, self._encrypt_field(getattr(account, name)))

    def _decrypt_account_fields(self, account: Account) -> Account:
        for name in SENSITIVE_FIELDS:
            setattr(account, name, self._decrypt_field(getattr(account, name)))
        return account

    def migrate_encrypt_sensitive_fields(self) -> int:
        if not self._crypto:
            raise ValueError("Encryption is not enabled")
        updated = 0
        with self.session() as db:
            accounts = list(db.scalars(select(Account)))
            for account in accounts:
                changed = False
                for name in SENSITIVE_FIELDS:
                    raw = getattr(account, name)
                    if raw and not self._crypto.is_encrypted(raw):
                        setattr(account, name, self._crypto.encrypt(raw))
                        changed = True
                if changed:
                    updated += 1
                    account.updated_at = datetime.now(timezone.utc)
            db.commit()
        return updated

    def migrate_decrypt_sensitive_fields(self) -> int:
        if not self._crypto:
            raise ValueError("Encryption is not enabled")
        updated = 0
        with self.session() as db:
            accounts = list(db.scalars(select(Account)))
            for account in accounts:
                changed = False
                for name in SENSITIVE_FIELDS:
                    raw = getattr(account, name)
                    if raw and self._crypto.is_encrypted(raw):
                        setattr(account, name, self._crypto.decrypt(raw))
                        changed = True
                if changed:
                    updated += 1
                    account.updated_at = datetime.now(timezone.utc)
            db.commit()
        return updated

    def init_db(self) -> None:
        Base.metadata.create_all(self.engine)
        self._ensure_auth_mode_column()
        self._ensure_accept_language_column()

    def _ensure_auth_mode_column(self) -> None:
        """Add auth_mode column for existing SQLite DBs created before this field."""
        from sqlalchemy import inspect, text

        inspector = inspect(self.engine)
        if "accounts" not in inspector.get_table_names():
            return
        columns = {col["name"] for col in inspector.get_columns("accounts")}
        if "auth_mode" in columns:
            return

        with self.engine.begin() as conn:
            conn.execute(
                text(f"ALTER TABLE accounts ADD COLUMN auth_mode VARCHAR(32) DEFAULT '{AuthMode.WALLET}'")
            )
        logger.info("Migrated accounts table: added auth_mode column")

    def _ensure_accept_language_column(self) -> None:
        """Add accept_language column for existing SQLite DBs."""
        from sqlalchemy import inspect, text

        inspector = inspect(self.engine)
        if "accounts" not in inspector.get_table_names():
            return
        columns = {col["name"] for col in inspector.get_columns("accounts")}
        if "accept_language" in columns:
            return

        with self.engine.begin() as conn:
            conn.execute(text("ALTER TABLE accounts ADD COLUMN accept_language VARCHAR(128)"))
        logger.info("Migrated accounts table: added accept_language column")

    @staticmethod
    def _personalize_user_agent(base_ua: str, seed: int) -> str:
        """
        Make UA per-account unique when pool is small (or one line).
        Changes only Chrome build tail to keep UA realistic.
        """
        match = re.search(r"Chrome/(\d+)\.(\d+)\.(\d+)\.(\d+)", base_ua)
        if not match:
            return base_ua
        major, minor, build, patch = match.groups()
        # Keep in plausible range, vary deterministically by account index.
        new_patch = 80 + ((int(patch) + seed) % 120)
        return re.sub(
            r"Chrome/\d+\.\d+\.\d+\.\d+",
            f"Chrome/{major}.{minor}.{build}.{new_patch}",
            base_ua,
            count=1,
        )

    def session(self) -> Session:
        return self.SessionLocal()

    @staticmethod
    def _load_lines(path: str) -> list[str]:
        file_path = Path(path)
        if not file_path.exists():
            return []
        return [
            line.strip()
            for line in file_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    @staticmethod
    def _split_fields(line: str) -> list[str]:
        delimiter = "|" if "|" in line else ","
        return [part.strip() for part in line.split(delimiter) if part.strip()]

    @staticmethod
    def _is_private_key(value: str) -> bool:
        return bool(re.fullmatch(r"0x[0-9a-fA-F]{64}", value))

    @classmethod
    def _derive_wallet_address(cls, private_key: str, explicit: Optional[str] = None) -> str:
        if explicit:
            return explicit
        return EthAccount.from_key(private_key).address

    @classmethod
    def parse_wallet_line(cls, line: str, default_mode: str = AuthMode.WALLET) -> dict[str, Any]:
        """
        Supported formats (comma or pipe):
          0xPRIVATE_KEY
          wallet,0xPRIVATE_KEY[,0xADDRESS]
          google_wallet,email,refresh_token,0xPRIVATE_KEY[,0xADDRESS]
        """
        parts = cls._split_fields(line)
        if not parts:
            raise ValueError("Empty wallet line")

        if len(parts) == 1:
            if not cls._is_private_key(parts[0]):
                raise ValueError(f"Expected private key, got: {parts[0][:16]}...")
            private_key = parts[0]
            address = cls._derive_wallet_address(private_key)
            return {
                "auth_mode": default_mode,
                "email": address.lower(),
                "private_key": private_key,
                "wallet_address": address,
            }

        mode = parts[0].lower()
        if mode not in AuthMode.ALL:
            if cls._is_private_key(parts[0]):
                private_key = parts[0]
                address = cls._derive_wallet_address(
                    private_key, parts[1] if len(parts) > 1 else None
                )
                return {
                    "auth_mode": default_mode,
                    "email": address.lower(),
                    "private_key": private_key,
                    "wallet_address": address,
                }
            raise ValueError(f"Unknown auth_mode: {mode}")

        if mode == AuthMode.WALLET:
            if len(parts) < 2:
                raise ValueError("wallet line requires private_key")
            private_key = parts[1]
            address = cls._derive_wallet_address(
                private_key, parts[2] if len(parts) > 2 else None
            )
            return {
                "auth_mode": AuthMode.WALLET,
                "email": address.lower(),
                "private_key": private_key,
                "wallet_address": address,
            }

        if len(parts) < 4:
            raise ValueError(
                "google_wallet line requires: google_wallet,email,refresh_token,private_key[,address]"
            )

        email = parts[1].lower()
        private_key = parts[3]
        address = cls._derive_wallet_address(
            private_key, parts[4] if len(parts) > 4 else None
        )
        return {
            "auth_mode": AuthMode.GOOGLE_WALLET,
            "email": email,
            "google_refresh_token": parts[2],
            "private_key": private_key,
            "wallet_address": address,
        }

    def load_accounts_from_data(self, config: dict[str, Any], *, wipe: bool = True) -> int:
        """Load accounts from data/wallets.txt + data/proxies.txt into DB."""
        paths = config.get("paths", {})
        wallets_path = paths.get("wallets", "data/wallets.txt")
        proxies_path = paths.get("proxies", "data/proxies.txt")
        user_agents_path = paths.get("user_agents", "data/user_agents.txt")
        default_mode = config.get("mahojin", {}).get("default_auth_mode", AuthMode.WALLET)
        lang_pool = config.get("mahojin", {}).get(
            "accept_languages",
            [
                "sr-RS,sr;q=0.9,en-US;q=0.8,en;q=0.7",
                "en-US,en;q=0.9",
            ],
        )

        wallet_lines = self._load_lines(wallets_path)
        proxies = self._load_lines(proxies_path)
        user_agents = self._load_lines(user_agents_path)

        if not wallet_lines:
            raise ValueError(f"No wallets found in {wallets_path}")
        if not proxies:
            raise ValueError(f"No proxies found in {proxies_path}")

        parsed_wallets: list[dict[str, Any]] = []
        seen_emails: set[str] = set()
        duplicate_source_rows = 0
        for idx, line in enumerate(wallet_lines, start=1):
            try:
                parsed = self.parse_wallet_line(line, default_mode=default_mode)
                email = parsed["email"].lower()
                if email in seen_emails:
                    duplicate_source_rows += 1
                    logger.warning(
                        "Skip duplicate wallet in %s:%s (%s)",
                        wallets_path,
                        idx,
                        email,
                    )
                    continue
                seen_emails.add(email)
                parsed_wallets.append(parsed)
            except ValueError as exc:
                raise ValueError(f"{wallets_path}:{idx}: {exc}") from exc

        with self.session() as db:
            if wipe:
                db.query(Account).delete()

            start_idx = 0 if wipe else db.query(Account).count()

            created = 0
            skipped = 0
            for idx, wallet in enumerate(parsed_wallets):
                if not wipe:
                    exists = db.execute(
                        select(Account.id).where(Account.email == wallet["email"])
                    ).scalar_one_or_none()
                    if exists:
                        skipped += 1
                        continue

                account = Account(
                    email=wallet["email"],
                    auth_mode=wallet["auth_mode"],
                    google_refresh_token=wallet.get("google_refresh_token"),
                    private_key=wallet["private_key"],
                    wallet_address=wallet["wallet_address"],
                    proxy=proxies[(start_idx + idx) % len(proxies)],
                    user_agent=self._personalize_user_agent(
                        user_agents[(start_idx + idx) % len(user_agents)]
                        if user_agents
                        else "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
                        seed=start_idx + idx + 1,
                    ),
                    accept_language=lang_pool[(start_idx + idx) % len(lang_pool)]
                    if lang_pool
                    else None,
                    status=AccountStatus.ACTIVE,
                )
                self._encrypt_account_fields(account)
                db.add(account)
                created += 1

            db.commit()
            logger.info(
                "Loaded %s accounts from %s (skipped db=%s, duplicate source=%s, proxies: %s, wipe=%s)",
                created,
                wallets_path,
                skipped,
                duplicate_source_rows,
                proxies_path,
                wipe,
            )
            return created

    def task1_generate_accounts(self, config: dict[str, Any]) -> int:
        """
        Task 1: sync DB from data/wallets.txt + data/proxies.txt.
        If accounts exist — delete and reload; if empty — load fresh.
        """
        existing = self.count_accounts()
        if existing > 0:
            logger.info(
                "Task 1: in DB %s account(s) — delete and reload from data/",
                existing,
            )
        else:
            logger.info("Task 1: DB is empty — generate from data/")

        return self.load_accounts_from_data(config, wipe=True)

    def count_accounts(self) -> int:
        with self.session() as db:
            return db.query(Account).count()

    def clear_accounts(self) -> int:
        with self.session() as db:
            count = db.query(Account).count()
            db.query(Account).delete()
            db.commit()
            return count

    def set_auth_mode(self, account_id: int, auth_mode: str) -> bool:
        if auth_mode not in AuthMode.ALL:
            raise ValueError(f"auth_mode must be one of: {', '.join(sorted(AuthMode.ALL))}")

        with self.session() as db:
            account = db.get(Account, account_id)
            if not account:
                return False
            account.auth_mode = auth_mode
            account.updated_at = datetime.now(timezone.utc)
            db.commit()
            return True

    def delete_account(self, account_id: int) -> bool:
        with self.session() as db:
            account = db.get(Account, account_id)
            if not account:
                return False
            db.delete(account)
            db.commit()
            return True

    def list_proxies(self, config: dict[str, Any]) -> list[str]:
        """Proxy pool: file + unique proxies assigned to accounts."""
        paths = config.get("paths", {})
        proxies_path = paths.get("proxies", "data/proxies.txt")
        from_file = self._load_lines(proxies_path)

        with self.session() as db:
            from_db = [
                row[0]
                for row in db.execute(
                    select(Account.proxy).where(Account.proxy.is_not(None)).distinct()
                )
                if row[0]
            ]

        merged: list[str] = []
        seen: set[str] = set()
        for proxy in from_file + from_db:
            if proxy not in seen:
                seen.add(proxy)
                merged.append(proxy)
        return merged

    def list_accounts(
        self,
        *,
        status: Optional[str] = None,
        start_id: int = 1,
    ) -> list[Account]:
        with self.session() as db:
            stmt = select(Account).where(Account.id >= start_id).order_by(Account.id)
            if status:
                stmt = stmt.where(Account.status == status)
            accounts = list(db.scalars(stmt))
            for acc in accounts:
                self._decrypt_account_fields(acc)
                db.expunge(acc)
            return accounts

    def get_account(self, account_id: int) -> Optional[Account]:
        with self.session() as db:
            account = db.get(Account, account_id)
            if not account:
                return None
            self._decrypt_account_fields(account)
            db.expunge(account)
            return account

    def save_cookies(self, account_id: int, cookies: dict[str, str]) -> None:
        payload = json.dumps(cookies)
        encrypted = self._encrypt_field(payload)
        with self.session() as db:
            account = db.get(Account, account_id)
            if not account:
                return
            account.session_cookies = encrypted
            account.updated_at = datetime.now(timezone.utc)
            db.commit()

    def load_cookies(self, account_id: int) -> dict[str, str]:
        with self.session() as db:
            account = db.get(Account, account_id)
            if not account or not account.session_cookies:
                return {}
            raw = self._decrypt_field(account.session_cookies) or ""
            return json.loads(raw)

    def set_status(self, account_id: int, status: str, error: Optional[str] = None) -> None:
        with self.session() as db:
            account = db.get(Account, account_id)
            if not account:
                return
            account.status = status
            account.last_error = error
            account.updated_at = datetime.now(timezone.utc)
            db.commit()

    def rotate_proxy(self, account_id: int, new_proxy: str) -> None:
        with self.session() as db:
            account = db.get(Account, account_id)
            if not account:
                return
            account.proxy = new_proxy
            account.updated_at = datetime.now(timezone.utc)
            db.commit()


def _normalize_config_paths(cfg: dict[str, Any]) -> dict[str, Any]:
    db_cfg = cfg.setdefault("database", {})
    if "url" in db_cfg:
        db_cfg["url"] = resolve_sqlite_url(str(db_cfg["url"]))
    if db_cfg.get("salt_path"):
        db_cfg["salt_path"] = str(resolve_path(db_cfg["salt_path"]))

    paths_cfg = cfg.setdefault("paths", {})
    for key, value in list(paths_cfg.items()):
        if value:
            paths_cfg[key] = str(resolve_path(value))

    return cfg


def load_config(path: str = "config.yaml") -> dict[str, Any]:
    from dotenv import load_dotenv

    from paths import APP_ROOT

    config_path = resolve_path(path)
    load_dotenv(APP_ROOT / ".env")
    with open(config_path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    return _normalize_config_paths(cfg)


def init_db_manager(config: dict[str, Any], *, crypto: Optional[FieldCrypto] = None) -> DBManager:
    if crypto is None:
        crypto = load_field_crypto(config)
    manager = DBManager(config["database"]["url"], crypto=crypto)
    manager.init_db()
    if crypto:
        logger.info("DB encryption enabled (salt + password)")
    return manager
