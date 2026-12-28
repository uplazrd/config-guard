"""Уведомления Telegram без передачи содержимого файлов."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .config import Config, EVENT_LABELS
from .errors import ConfigError, TelegramError

_TOKEN_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]+")


def sanitize_secret(text: str, token: str = "") -> str:
    """Убрать токен из текста ошибки перед записью в журнал."""
    cleaned = text
    if token:
        cleaned = cleaned.replace(token, "***")
    cleaned = _TOKEN_RE.sub("bot***", cleaned)
    return cleaned


def message_for_incident(
    *,
    incident_id: int,
    path: str,
    event_type: str,
    baseline_sha256: str | None,
    actual_sha256: str | None,
    detected_at: str,
) -> str:
    """Текст уведомления: только метаданные, без строк и diff."""
    baseline_line = baseline_sha256 or "файл отсутствовал в эталоне"
    actual_line = actual_sha256 or "файл отсутствует"
    label = EVENT_LABELS.get(event_type, event_type)
    return (
        "Контроль конфигурации: обнаружено изменение\n"
        f"Событие: {event_type} ({label})\n"
        f"Путь: {path}\n"
        f"Время обнаружения: {detected_at}\n"
        f"SHA-256 эталона: {baseline_line}\n"
        f"SHA-256 текущей версии: {actual_line}\n"
        f"Номер события: {incident_id}"
    )


@dataclass
class TelegramClient:
    token: str
    chat_id: str
    api_base: str = "https://api.telegram.org"
    timeout: float = 15.0

    def send(self, text: str) -> int:
        url = f"{self.api_base.rstrip('/')}/bot{self.token}/sendMessage"
        payload = json.dumps(
            {
                "chat_id": self.chat_id,
                "text": text,
                "disable_web_page_preview": True,
            }
        ).encode("utf-8")
        request = Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except HTTPError as exc:
            description = ""
            try:
                body = json.loads(exc.read().decode("utf-8", errors="replace"))
                if isinstance(body, dict):
                    description = str(body.get("description", ""))
            except (ValueError, OSError):
                description = ""
            detail = description or str(exc.reason)
            raise TelegramError(
                f"Telegram API вернул HTTP {exc.code}: {sanitize_secret(detail, self.token)}"
            ) from exc
        except (URLError, TimeoutError, OSError) as exc:
            reason = exc.reason if isinstance(exc, URLError) else exc
            raise TelegramError(
                f"Не удалось обратиться к Telegram API: {sanitize_secret(str(reason), self.token)}"
            ) from exc

        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise TelegramError("Telegram API вернул некорректный JSON") from exc
        if not isinstance(parsed, dict) or not parsed.get("ok"):
            description = parsed.get("description", "неизвестная ошибка") if isinstance(parsed, dict) else "неизвестная ошибка"
            raise TelegramError(f"Telegram API отклонил сообщение: {sanitize_secret(str(description), self.token)}")
        result = parsed.get("result")
        message_id = result.get("message_id") if isinstance(result, dict) else None
        if not isinstance(message_id, int):
            raise TelegramError("Telegram API не вернул message_id")
        return message_id


def sender_from_env(config: Config) -> TelegramClient:
    token = os.environ.get(config.telegram.token_env, "").strip()
    chat_id = os.environ.get(config.telegram.chat_id_env, "").strip()
    missing: list[str] = []
    if not token:
        missing.append(config.telegram.token_env)
    if not chat_id:
        missing.append(config.telegram.chat_id_env)
    if missing:
        raise ConfigError(
            "Telegram включён, но не заданы переменные окружения: " + ", ".join(missing)
        )
    return TelegramClient(token=token, chat_id=chat_id)
