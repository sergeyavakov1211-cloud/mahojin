"""Interactive database management menu."""

from __future__ import annotations

from db_manager import AuthMode, init_db_manager, load_config


def _mask(value: str | None, visible: int = 6) -> str:
    if not value:
        return "-"
    if len(value) <= visible * 2:
        return value[:4] + "..."
    return f"{value[:visible]}...{value[-visible:]}"


def show_accounts(db) -> None:
    accounts = db.list_accounts(start_id=1)
    if not accounts:
        print("\nБаза пуста. Загрузите аккаунты (пункт 2 или 3).\n")
        return

    print(f"\n{'ID':>4}  {'MODE':<14}  {'WALLET':<14}  {'PROXY':<28}  {'STATUS':<8}")
    print("-" * 80)
    for acc in accounts:
        wallet = _mask(acc.wallet_address or acc.email, 4)
        proxy = _mask(acc.proxy, 8)
        print(f"{acc.id:>4}  {acc.auth_mode:<14}  {wallet:<14}  {proxy:<28}  {acc.status:<8}")
    print(f"\nВсего: {len(accounts)}\n")


def confirm(prompt: str) -> bool:
    answer = input(f"{prompt} [y/N]: ").strip().lower()
    return answer in {"y", "yes", "д", "да"}


def pick_auth_mode() -> str:
    print("\nРежим авторизации:")
    print("  1 — wallet        (только кошелёк)")
    print("  2 — google_wallet (Google + кошелёк)")
    choice = input("Выбор [1]: ").strip() or "1"
    return AuthMode.GOOGLE_WALLET if choice == "2" else AuthMode.WALLET


def load_menu(db, config, *, wipe: bool) -> None:
    paths = config.get("paths", {})
    wallets = paths.get("wallets", "data/wallets.txt")
    proxies = paths.get("proxies", "data/proxies.txt")

    action = "заменить все" if wipe else "добавить новые"
    print(f"\nБудет выполнено: {action}")
    print(f"  wallets: {wallets}")
    print(f"  proxies: {proxies}")

    if wipe and not confirm("Удалить текущие аккаунты и загрузить заново?"):
        print("Отменено.")
        return

    try:
        created = db.load_accounts_from_data(config, wipe=wipe)
        print(f"Готово: загружено {created} аккаунт(ов).\n")
    except ValueError as exc:
        print(f"Ошибка: {exc}\n")


def change_auth_mode(db) -> None:
    show_accounts(db)
    raw = input("ID аккаунта (Enter — отмена): ").strip()
    if not raw:
        return
    if not raw.isdigit():
        print("Нужен числовой ID.\n")
        return

    mode = pick_auth_mode()
    if db.set_auth_mode(int(raw), mode):
        print(f"Аккаунт #{raw} → auth_mode={mode}\n")
    else:
        print(f"Аккаунт #{raw} не найден.\n")


def delete_account(db) -> None:
    show_accounts(db)
    raw = input("ID для удаления (Enter — отмена): ").strip()
    if not raw or not raw.isdigit():
        return
    if not confirm(f"Удалить аккаунт #{raw}?"):
        print("Отменено.")
        return
    if db.delete_account(int(raw)):
        print("Удалено.\n")
    else:
        print("Аккаунт не найден.\n")


def clear_db(db) -> None:
    count = db.count_accounts()
    if count == 0:
        print("\nБаза уже пуста.\n")
        return
    if not confirm(f"Удалить все {count} аккаунт(ов)?"):
        print("Отменено.")
        return
    removed = db.clear_accounts()
    print(f"Удалено {removed} аккаунт(ов).\n")


def encrypt_db_fields(db) -> None:
    if not db._crypto:
        print("\nШифрование выключено. В config.yaml: database.encryption_enabled: true\n")
        return
    updated = db.migrate_encrypt_sensitive_fields()
    print(f"\nЗашифровано полей у {updated} аккаунт(ов).\n")


def run_db_menu(config_path: str = "config.yaml") -> None:
    config = load_config(config_path)
    db = init_db_manager(config)

    menu = """
╔══════════════════════════════════════╗
║       Mahojin — управление БД        ║
╠══════════════════════════════════════╣
║  1  Показать аккаунты                ║
║  2  Task 1: sync из data/ (replace)  ║
║  3  Добавить из data/ (append)       ║
║  4  Сменить auth_mode аккаунта       ║
║  5  Удалить аккаунт                  ║
║  6  Очистить БД                      ║
║  7  Зашифровать поля в БД            ║
║  0  Выход                            ║
╚══════════════════════════════════════╝
"""

    while True:
        print(menu)
        choice = input("Выбор: ").strip()

        if choice == "0":
            print("Выход.")
            break
        if choice == "1":
            show_accounts(db)
        elif choice == "2":
            try:
                created = db.task1_generate_accounts(config)
                print(f"Готово: {created} аккаунт(ов).\n")
            except ValueError as exc:
                print(f"Ошибка: {exc}\n")
        elif choice == "3":
            load_menu(db, config, wipe=False)
        elif choice == "4":
            change_auth_mode(db)
        elif choice == "5":
            delete_account(db)
        elif choice == "6":
            clear_db(db)
        elif choice == "7":
            encrypt_db_fields(db)
        else:
            print("Неизвестный пункт.\n")
