"""Загрузка YAML-конфигурации и работа с масками путей."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from .errors import ConfigError

EVENT_LABELS = {
    "new": "новый файл",
    "modified": "изменён",
    "deleted": "удалён",
}


@dataclass(frozen=True)
class WatchedConfig:
    root: Path
    masks: tuple[str, ...]


@dataclass(frozen=True)
class TelegramConfig:
    enabled: bool = False
    token_env: str = "TELEGRAM_BOT_TOKEN"
    chat_id_env: str = "TELEGRAM_CHAT_ID"


@dataclass(frozen=True)
class Config:
    source: Path
    watched: WatchedConfig
    state_dir: Path
    scan_interval_seconds: float = 5.0
    debounce_seconds: float = 0.5
    telegram: TelegramConfig = TelegramConfig()


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: ожидается YAML-словарь")
    return value


def _check_keys(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"{where}: неизвестные параметры: {', '.join(unknown)}")


def _positive_number(value: Any, name: str, *, allow_zero: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name}: ожидается число")
    if value < 0 or (value == 0 and not allow_zero):
        comparison = ">= 0" if allow_zero else "> 0"
        raise ConfigError(f"{name}: требуется значение {comparison}")
    return float(value)


def _mask_list(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError("watched.masks: требуется непустой список масок")
    masks: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError("watched.masks: каждая маска должна быть непустой строкой")
        mask = item.strip()
        pure = PurePosixPath(mask)
        if pure.is_absolute() or ".." in pure.parts or "\x00" in mask:
            raise ConfigError(f"watched.masks: недопустимая маска {mask!r}")
        masks.append(mask)
    return tuple(masks)


def load_config(path: str | os.PathLike[str]) -> Config:
    source = Path(path).expanduser()
    if not source.is_file():
        raise ConfigError(f"Файл конфигурации не найден: {source}")
    try:
        raw = yaml.safe_load(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"Не удалось прочитать {source}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Некорректный YAML в {source}: {exc}") from exc

    data = _mapping(raw, "конфигурация")
    _check_keys(
        data,
        {"watched", "state_dir", "scan_interval_seconds", "debounce_seconds", "telegram"},
        "конфигурация",
    )

    watched_raw = _mapping(data.get("watched"), "watched")
    _check_keys(watched_raw, {"root", "masks"}, "watched")
    root_value = watched_raw.get("root")
    if not isinstance(root_value, str) or not root_value.strip():
        raise ConfigError("watched.root: требуется путь к каталогу")
    root = Path(root_value).expanduser().resolve()
    if not root.is_dir():
        raise ConfigError(f"watched.root: каталог не существует: {root}")
    masks = _mask_list(watched_raw.get("masks"))

    state_value = data.get("state_dir")
    if not isinstance(state_value, str) or not state_value.strip():
        raise ConfigError("state_dir: требуется путь к каталогу состояния")
    state_dir = Path(state_value).expanduser().resolve()
    if state_dir == root or state_dir.is_relative_to(root) or root.is_relative_to(state_dir):
        raise ConfigError("state_dir и watched.root не должны совпадать или вкладываться друг в друга")

    scan_interval = _positive_number(
        data.get("scan_interval_seconds", 5.0), "scan_interval_seconds"
    )
    debounce = _positive_number(
        data.get("debounce_seconds", 0.5), "debounce_seconds", allow_zero=True
    )

    telegram_raw = data.get("telegram", {})
    if telegram_raw is None:
        telegram_raw = {}
    telegram_map = _mapping(telegram_raw, "telegram")
    _check_keys(telegram_map, {"enabled", "token_env", "chat_id_env"}, "telegram")
    enabled = telegram_map.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("telegram.enabled: ожидается true или false")
    token_env = telegram_map.get("token_env", "TELEGRAM_BOT_TOKEN")
    chat_id_env = telegram_map.get("chat_id_env", "TELEGRAM_CHAT_ID")
    for name, value in (("telegram.token_env", token_env), ("telegram.chat_id_env", chat_id_env)):
        if not isinstance(value, str) or not value.strip() or any(ch.isspace() for ch in value):
            raise ConfigError(f"{name}: требуется имя переменной окружения")
    telegram = TelegramConfig(
        enabled=enabled,
        token_env=token_env.strip(),
        chat_id_env=chat_id_env.strip(),
    )

    return Config(
        source=source.resolve(),
        watched=WatchedConfig(root=root, masks=masks),
        state_dir=state_dir,
        scan_interval_seconds=scan_interval,
        debounce_seconds=debounce,
        telegram=telegram,
    )


def rel_matches(rel_path: str, masks: tuple[str, ...] | list[str]) -> bool:
    """Проверить путь относительно watched.root по маскам.

    Маска без '/' применяется к имени файла в любом подкаталоге,
    маска с '/' - ко всему относительному POSIX-пути.
    """
    rel = PurePosixPath(rel_path).as_posix()
    name = PurePosixPath(rel).name
    for mask in masks:
        if "/" in mask:
            if fnmatch.fnmatchcase(rel, mask):
                return True
        elif fnmatch.fnmatchcase(name, mask):
            return True
    return False


def normalize_rel_path(root: Path, raw: str) -> str:
    """Преобразовать путь из CLI в безопасный относительный POSIX-путь."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise ConfigError("Путь не должен быть пустым")
    root_abs = os.path.abspath(str(root))
    raw_abs = os.path.abspath(raw) if os.path.isabs(raw) else os.path.abspath(os.path.join(root_abs, raw))
    try:
        if os.path.commonpath([root_abs, raw_abs]) != root_abs:
            raise ConfigError(f"Путь вне контролируемого каталога: {raw}")
        rel_os = os.path.relpath(raw_abs, root_abs)
    except ValueError as exc:
        raise ConfigError(f"Путь вне контролируемого каталога: {raw}") from exc
    rel = PurePosixPath(*Path(rel_os).parts).as_posix()
    if rel in ("", ".") or rel.startswith("../") or rel == ".." or PurePosixPath(rel).is_absolute():
        raise ConfigError(f"Недопустимый путь: {raw}")
    return rel
