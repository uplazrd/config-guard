from __future__ import annotations

import io
import json
from urllib.error import HTTPError, URLError

import pytest

from config_guard import telegram as telegram_module
from config_guard.errors import ConfigError, TelegramError
from config_guard.telegram import (
    TelegramClient,
    message_for_incident,
    sanitize_secret,
    sender_from_env,
)


class FakeResponse:
    def __init__(self, payload: dict):
        self._payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self) -> bytes:
        return self._payload


def test_message_contains_only_metadata():
    text = message_for_incident(
        incident_id=7,
        path="web.conf",
        event_type="modified",
        baseline_sha256="a" * 64,
        actual_sha256="b" * 64,
        detected_at="2026-12-26T12:00:00+03:00",
    )
    assert "modified" in text
    assert "web.conf" in text
    assert "a" * 64 in text and "b" * 64 in text
    assert "2026-12-26T12:00:00+03:00" in text
    assert "Номер события: 7" in text


def test_telegram_client_success(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout=0):
        captured["url"] = request.full_url
        captured["data"] = json.loads(request.data.decode("utf-8"))
        captured["timeout"] = timeout
        return FakeResponse({"ok": True, "result": {"message_id": 42}})

    monkeypatch.setattr(telegram_module, "urlopen", fake_urlopen)
    client = TelegramClient(token="123456:ABCDEF", chat_id="999", timeout=7)
    message_id = client.send("Тестовое сообщение")
    assert message_id == 42
    assert captured["url"] == "https://api.telegram.org/bot123456:ABCDEF/sendMessage"
    assert captured["data"]["chat_id"] == "999"
    assert captured["data"]["text"] == "Тестовое сообщение"
    assert captured["data"]["disable_web_page_preview"] is True
    assert captured["timeout"] == 7


def test_telegram_client_http_error_redacts_token(monkeypatch):
    token = "123456:SECRET_TOKEN"

    def fake_urlopen(request, timeout=0):
        raise HTTPError(request.full_url, 500, f"bad bot{token}", {}, io.BytesIO(b"not-json"))

    monkeypatch.setattr(telegram_module, "urlopen", fake_urlopen)
    client = TelegramClient(token=token, chat_id="999")
    with pytest.raises(TelegramError) as info:
        client.send("text")
    assert token not in str(info.value)
    assert "bot***" in str(info.value)
    assert "HTTP 500" in str(info.value)


def test_telegram_client_network_error_redacts_token(monkeypatch):
    token = "123456:SECRET_TOKEN"

    def fake_urlopen(request, timeout=0):
        raise URLError(OSError(f"cannot connect to bot{token}"))

    monkeypatch.setattr(telegram_module, "urlopen", fake_urlopen)
    client = TelegramClient(token=token, chat_id="999")
    with pytest.raises(TelegramError) as info:
        client.send("text")
    assert token not in str(info.value)
    assert "bot***" in str(info.value)


def test_telegram_client_rejects_bad_response(monkeypatch):
    monkeypatch.setattr(
        telegram_module,
        "urlopen",
        lambda request, timeout=0: FakeResponse({"ok": False, "description": "chat not found"}),
    )
    client = TelegramClient(token="123456:SECRET", chat_id="wrong")
    with pytest.raises(TelegramError, match="chat not found"):
        client.send("text")

    monkeypatch.setattr(
        telegram_module,
        "urlopen",
        lambda request, timeout=0: FakeResponse({"ok": True, "result": {}}),
    )
    with pytest.raises(TelegramError, match="message_id"):
        client.send("text")


def test_sanitize_secret():
    token = "123:abc_DEF-456"
    assert token not in sanitize_secret(f"error {token}", token)
    assert "bot***" in sanitize_secret("url bot123:abc_DEF-456/sendMessage")


def test_sender_from_env_requires_both_values(lab, monkeypatch):
    cfg = lab.load(telegram=True)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    with pytest.raises(ConfigError) as info:
        sender_from_env(cfg)
    message = str(info.value)
    assert "TELEGRAM_BOT_TOKEN" in message and "TELEGRAM_CHAT_ID" in message

    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:token")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "777")
    sender = sender_from_env(cfg)
    assert isinstance(sender, TelegramClient)
    assert sender.token == "123:token" and sender.chat_id == "777"
