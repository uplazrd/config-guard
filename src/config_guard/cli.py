"""Командный интерфейс config-guard."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from . import __version__
from .config import EVENT_LABELS, Config, load_config
from .daemon import run_agent
from .errors import ConfigGuardError, RestoreRaceError
from .operations import accept_changes, apply_restore, prepare_restore, record_restore_cancelled
from .store import StateStore

DEFAULT_CONFIG = os.environ.get("CONFIG_GUARD_CONFIG", "/etc/config-guard/config.yaml")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="config-guard",
        description="Контроль изменений конфигурационных файлов Linux",
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG,
        help=f"путь к YAML-конфигурации (по умолчанию {DEFAULT_CONFIG})",
    )
    parser.add_argument("--version", action="version", version=f"config-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="КОМАНДА")

    sub.add_parser("init", help="создать эталон и сохранить контрольные суммы SHA-256")

    run = sub.add_parser("run", help="запустить агент (наблюдение и периодическая сверка)")
    run.add_argument("--once", action="store_true", help="выполнить одну сверку и завершиться")

    status = sub.add_parser("status", help="показать эталон и активные расхождения")
    status.add_argument("--diff", action="store_true", help="показать построчные различия")

    journal = sub.add_parser("journal", help="показать журнал событий")
    journal.add_argument("-n", "--limit", type=int, default=50, help="сколько последних записей вывести")
    journal.add_argument("--json", action="store_true", help="вывести JSON Lines")

    restore = sub.add_parser("restore", help="восстановить один файл из эталона")
    restore.add_argument("path", help="путь файла (относительно watched.root или абсолютный)")

    accept = sub.add_parser("accept", help="принять согласованные расхождения в новый эталон")
    accept.add_argument("paths", nargs="*", help="пути файлов")
    accept.add_argument("--all", action="store_true", help="принять все активные расхождения")
    return parser


def _label(event_type: str | None) -> str:
    if event_type is None:
        return "нет"
    return EVENT_LABELS.get(event_type, event_type)


def cmd_init(config: Config) -> int:
    store = StateStore(config)
    entries = store.initialize_baseline()
    print(f"Эталон создан: {config.watched.root}")
    print(f"Файлов в эталоне: {len(entries)}")
    for entry in entries:
        print(f"  {entry.path}  sha256={entry.sha256}  версия=#{entry.version_id}")
    print("Повторный init запрещён: эталон не перезаписывается.")
    return 0


def cmd_run(config: Config, once: bool) -> int:
    return run_agent(config, once=once)


def cmd_status(config: Config, show_diff: bool) -> int:
    store = StateStore(config)
    snapshot = store.status()
    print(f"Каталог наблюдения: {config.watched.root}")
    print(f"Маски: {', '.join(config.watched.masks)}")
    print(f"Эталон (файлов: {len(snapshot.baseline)}):")
    if not snapshot.baseline:
        print("  (файлов нет)")
    for base in snapshot.baseline:
        print(f"  {base.path}  sha256={base.sha256}  версия=#{base.version_id}")
    print(f"Активные расхождения: {len(snapshot.pending)}")
    if not snapshot.pending:
        print("  (нет)")
    for incident in snapshot.pending:
        print()
        print(f"  #{incident.id}  {incident.event_type} ({_label(incident.event_type)})  {incident.path}")
        print(f"    обнаружено: {incident.detected_at}")
        print(f"    эталон SHA-256: {incident.baseline_sha256 or '- (файла не было)'}")
        print(f"    сейчас SHA-256: {incident.actual_sha256 or '- (файл отсутствует)'}")
        print(f"    сохранённая версия: {'#' + str(incident.version_id) if incident.version_id else '-'}")
        if show_diff:
            if incident.diff:
                print("    различия:")
                for line in incident.diff.splitlines():
                    print(f"      {line}")
            else:
                print("    различия: нет")
    n = snapshot.notifications
    print()
    print(f"Уведомления Telegram: отправлено={n.sent}, ожидает={n.pending}, ошибок={n.failed}")
    return 1 if snapshot.pending else 0


def cmd_journal(config: Config, limit: int, as_json: bool) -> int:
    if limit <= 0:
        raise ConfigGuardError("Значение --limit должно быть положительным")
    store = StateStore(config)
    rows = store.read_journal(limit)
    if not rows:
        print("Журнал пуст.")
        return 0
    for entry in rows:
        if as_json:
            print(json.dumps(entry, ensure_ascii=False))
            continue
        parts = [entry["ts"], entry["event"]]
        if entry["path"]:
            parts.append(entry["path"])
        if entry["incident_id"] is not None:
            parts.append(f"событие=#{entry['incident_id']}")
        if entry["details"]:
            parts.append(json.dumps(entry["details"], ensure_ascii=False, sort_keys=True))
        print("  ".join(parts))
    return 0


def cmd_restore(config: Config, raw_path: str) -> int:
    store = StateStore(config)
    plan = prepare_restore(config, store, raw_path)
    if plan.event_type is None:
        print(f"Файл {plan.path} уже соответствует эталону. Восстановление не требуется.")
        return 0

    print(f"Восстановление файла: {plan.path}")
    print(f"Тип расхождения: {plan.event_type} ({_label(plan.event_type)})")
    print(f"Эталон SHA-256: {plan.baseline_sha256 or '- (файла не было)'}")
    print(f"Текущий SHA-256: {plan.current_sha256 or '- (файл отсутствует)'}")
    print("Различия по строкам (эталон → текущее состояние):")
    if plan.diff:
        print(plan.diff, end="" if plan.diff.endswith("\n") else "\n")
    else:
        print("(нет)")
    sys.stdout.flush()

    if plan.event_type == "new":
        prompt = f"Удалить новый файл {plan.path} и вернуть его отсутствие в эталоне? [y/N]: "
    else:
        prompt = f"Восстановить {plan.path} из эталона? [y/N]: "
    try:
        answer = input(prompt)
    except EOFError:
        answer = ""
    isatty = getattr(sys.stdin, "isatty", None)
    if callable(isatty) and not isatty():
        # При перенаправлении ввода эхо Enter не печатается; отделяем ответ от вывода.
        print()

    if answer.strip().lower() not in {"y", "yes", "д", "да"}:
        record_restore_cancelled(config, store, plan)
        print("Восстановление отменено. Файлы не изменены.")
        return 1

    try:
        outcome = apply_restore(config, store, plan)
    except RestoreRaceError as exc:
        print(f"Восстановление отменено: {exc}", file=sys.stderr)
        return 1

    if outcome.event_type == "new":
        print(f"Новый файл {outcome.path} удалён: эталон не содержит этот путь.")
    else:
        print(f"Файл {outcome.path} восстановлен из эталона. SHA-256: {outcome.restored_sha256}")
    if outcome.saved_version_id is not None:
        print(f"Текущая версия перед восстановлением сохранена: #{outcome.saved_version_id}")
    else:
        print("Текущая версия перед восстановлением отсутствовала, сохранять нечего.")
    if outcome.incident_id is not None:
        print(f"Расхождение #{outcome.incident_id} закрыто.")
    print("Остальные файлы не изменялись.")
    return 0


def cmd_accept(config: Config, paths: list[str], accept_all: bool) -> int:
    if accept_all and paths:
        raise ConfigGuardError("Используйте либо пути, либо --all")
    if not accept_all and not paths:
        raise ConfigGuardError("Укажите путь файла или --all")
    store = StateStore(config)
    results = accept_changes(config, store, paths, accept_all=accept_all)
    if not results:
        print("Активных расхождений нет; эталон не изменён.")
        return 0
    for result in results:
        if result.new_sha256 is not None:
            print(
                f"Принято в эталон: {result.path} ({_label(result.event_type)}) "
                f"sha256={result.new_sha256} (было: {result.old_sha256 or 'нет в эталоне'})"
            )
        else:
            print(
                f"Принято удаление: {result.path} исключён из эталона "
                f"(было: {result.old_sha256})"
            )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        if args.command == "init":
            return cmd_init(config)
        if args.command == "run":
            return cmd_run(config, once=bool(args.once))
        if args.command == "status":
            return cmd_status(config, show_diff=bool(args.diff))
        if args.command == "journal":
            return cmd_journal(config, limit=int(args.limit), as_json=bool(args.json))
        if args.command == "restore":
            return cmd_restore(config, args.path)
        if args.command == "accept":
            return cmd_accept(config, list(args.paths), accept_all=bool(args.all))
        raise ConfigGuardError(f"Неизвестная команда: {args.command}")
    except ConfigGuardError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Прервано пользователем.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
