"""CLI: init salt, encrypt/decrypt DB fields."""

from __future__ import annotations

import argparse
import getpass
import sys

from db_crypto import DEFAULT_SALT_PATH, FieldCrypto, load_field_crypto
from db_manager import init_db_manager, load_config


def cmd_init_salt(args: argparse.Namespace) -> int:
    path = FieldCrypto.generate_salt_file(args.salt_path)
    print(f"Salt created: {path} ({path.stat().st_size} bytes)")
    pwd = getpass.getpass("Задайте пароль шифрования БД (запомните): ")
    if not pwd:
        print("Пароль не введён.")
        return 1
    pwd2 = getpass.getpass("Повторите пароль: ")
    if pwd != pwd2:
        print("Пароли не совпадают.")
        return 1
    print("Пароль принят. При запуске main.py введите тот же пароль.")
    return 0


def cmd_encrypt_db(config: dict) -> int:
    crypto = load_field_crypto(config)
    if not crypto:
        print("Enable database.encryption_enabled in config.yaml")
        return 1

    db = init_db_manager(config, crypto=crypto)
    updated = db.migrate_encrypt_sensitive_fields()
    print(f"Encrypted {updated} account(s).")
    return 0


def cmd_decrypt_db(config: dict) -> int:
    crypto = load_field_crypto(config)
    if not crypto:
        print("Enable database.encryption_enabled in config.yaml")
        return 1

    db = init_db_manager(config, crypto=crypto)
    updated = db.migrate_decrypt_sensitive_fields()
    print(f"Decrypted {updated} account(s) — stored as plaintext in SQLite.")
    return 0


def cmd_test(config: dict) -> int:
    crypto = load_field_crypto(config)
    if not crypto:
        print("encryption_enabled is false")
        return 1
    sample = "0x" + "ab" * 32
    enc = crypto.encrypt(sample)
    dec = crypto.decrypt(enc)
    ok = dec == sample
    print(f"encrypt/decrypt test: {'OK' if ok else 'FAIL'}")
    print(f"  sample len={len(sample)} encrypted len={len(enc)}")
    return 0 if ok else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Mahojin DB field encryption")
    parser.add_argument("--config", default="config.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    p_salt = sub.add_parser("init-salt", help="Create random salt file")
    p_salt.add_argument("--salt-path", default=str(DEFAULT_SALT_PATH))

    sub.add_parser("encrypt-db", help="Encrypt sensitive columns in existing DB")
    sub.add_parser("decrypt-db", help="Decrypt all fields to plaintext (debug/export)")
    sub.add_parser("test", help="Round-trip encrypt/decrypt test")

    args = parser.parse_args()
    config = load_config(args.config)

    if args.command == "init-salt":
        sys.exit(cmd_init_salt(args))
    if args.command == "encrypt-db":
        sys.exit(cmd_encrypt_db(config))
    if args.command == "decrypt-db":
        sys.exit(cmd_decrypt_db(config))
    if args.command == "test":
        sys.exit(cmd_test(config))


if __name__ == "__main__":
    main()
