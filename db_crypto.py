"""Salt + password based encryption for sensitive DB fields."""

from __future__ import annotations

import base64
import getpass
import os
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ENC_PREFIX = "enc:v1:"
DEFAULT_SALT_PATH = Path("data/.mahojin_salt")
DEFAULT_ITERATIONS = 480_000

_cached_password: Optional[str] = None

SENSITIVE_FIELDS = (
    "private_key",
    "google_refresh_token",
    "google_auth_code",
    "oauth_state",
    "session_cookies",
)


class CryptoError(Exception):
    pass


class FieldCrypto:
    """Encrypt/decrypt text fields with PBKDF2 + Fernet (AES-128-CBC + HMAC)."""

    def __init__(self, *, password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS):
        if not password:
            raise CryptoError("Encryption password is empty")
        if len(salt) < 16:
            raise CryptoError("Salt must be at least 16 bytes")
        self.salt = salt
        self.iterations = iterations
        key = self._derive_key(password, salt, iterations)
        self._fernet = Fernet(key)

    @staticmethod
    def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

    @classmethod
    def from_password(
        cls,
        password: str,
        *,
        salt_path: Path | str = DEFAULT_SALT_PATH,
        iterations: int = DEFAULT_ITERATIONS,
        create_salt: bool = False,
    ) -> FieldCrypto:
        path = Path(salt_path)
        if path.exists():
            salt = path.read_bytes()
        elif create_salt:
            salt = os.urandom(32)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(salt)
        else:
            raise CryptoError(
                f"Salt file not found: {path}. Run: py -3 db_crypto_cli.py init-salt"
            )
        return cls(password=password, salt=salt, iterations=iterations)

    @staticmethod
    def generate_salt_file(path: Path | str = DEFAULT_SALT_PATH, *, length: int = 32) -> Path:
        file_path = Path(path)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_bytes(os.urandom(length))
        return file_path

    def is_encrypted(self, value: Optional[str]) -> bool:
        return bool(value and value.startswith(ENC_PREFIX))

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return plaintext
        if self.is_encrypted(plaintext):
            return plaintext
        token = self._fernet.encrypt(plaintext.encode("utf-8"))
        return ENC_PREFIX + token.decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ciphertext
        if not self.is_encrypted(ciphertext):
            return ciphertext
        payload = ciphertext[len(ENC_PREFIX) :].encode("ascii")
        try:
            return self._fernet.decrypt(payload).decode("utf-8")
        except InvalidToken as exc:
            raise CryptoError("Decryption failed — wrong password or corrupted data") from exc

    def encrypt_optional(self, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return self.encrypt(value)

    def decrypt_optional(self, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return self.decrypt(value)


def load_password(config: dict, *, prompt: Optional[str] = None, use_cache: bool = True) -> str:
    """Password: MAHOJIN_DB_PASSWORD → config → getpass (кэш на один запуск процесса)."""
    global _cached_password

    if use_cache and _cached_password:
        return _cached_password

    db_cfg = config.get("database", {})
    password = (os.getenv("MAHOJIN_DB_PASSWORD") or db_cfg.get("password") or "").strip()
    if not password:
        msg = prompt or db_cfg.get("password_prompt") or "Пароль шифрования БД: "
        password = getpass.getpass(msg)
        if not password:
            raise CryptoError("Пароль не введён")

    if use_cache:
        _cached_password = password
    return password


def clear_password_cache() -> None:
    global _cached_password
    _cached_password = None


def load_field_crypto(config: dict, *, create_salt: bool = False) -> Optional[FieldCrypto]:
    db_cfg = config.get("database", {})
    if not db_cfg.get("encryption_enabled", False):
        return None

    password = load_password(config)
    salt_path = db_cfg.get("salt_path", str(DEFAULT_SALT_PATH))
    iterations = int(db_cfg.get("pbkdf2_iterations", DEFAULT_ITERATIONS))
    return FieldCrypto.from_password(
        password,
        salt_path=salt_path,
        iterations=iterations,
        create_salt=create_salt,
    )
