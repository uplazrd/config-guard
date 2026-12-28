from __future__ import annotations

import json

import pytest

from config_guard.cli import main
from config_guard.config import load_config
from config_guard.store import StateStore
from conftest import DATABASE, INITIAL, WEB, apply_three_deviations, sha256_file, write_lf


def run_cli(capsys, lab, *args: str) -> tuple[int, str, str]:
    code = main(["--config", str(lab.config_path), *args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_full_cli_scenario(capsys, lab, monkeypatch):
    lab.load(telegram=False, scan_interval=0.1)

    code, out, err = run_cli(capsys, lab, "init")
    assert code == 0, err
    assert "Файлов в эталоне: 3" in out
    for name in INITIAL:
        assert sha256_file(lab.file(name)) in out
    baseline_hashes = {name: sha256_file(lab.file(name)) for name in INITIAL}

    code, out, err = run_cli(capsys, lab, "init")
    assert code == 1
    assert "уже создан" in err
    assert {name: sha256_file(lab.file(name)) for name in INITIAL} == baseline_hashes

    apply_three_deviations(lab)
    code, out, err = run_cli(capsys, lab, "run", "--once")
    assert code == 0, err
    assert "Обнаружено расхождение" in out
    assert "-    listen 8080;" in out and "+    listen 9090;" in out
    assert "-port = 5432" in out
    assert "+backend = memory" in out
    assert "Уведомление" not in out

    code, out, err = run_cli(capsys, lab, "status", "--diff")
    assert code == 1
    assert "Активные расхождения: 3" in out
    assert "-    listen 8080;" in out
    assert "-port = 5432" in out
    assert "+backend = memory" in out
    assert "отправлено=0, ожидает=0, ошибок=0" in out

    code, out, err = run_cli(capsys, lab, "journal")
    assert code == 0
    for event in ("modified", "deleted", "new", "baseline_initialized"):
        assert event in out

    # Отказ от восстановления: файл не меняется, пишется событие журнала.
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    code, out, err = run_cli(capsys, lab, "restore", "database.ini")
    assert code == 1
    assert "Различия по строкам" in out and "-port = 5432" in out
    assert "Восстановление отменено. Файлы не изменены." in out
    assert not lab.file("database.ini").exists()

    code, out, err = run_cli(capsys, lab, "journal", "--json", "-n", "5")
    events = [json.loads(line) for line in out.splitlines() if line.strip()]
    assert events[-1]["event"] == "restore_cancelled"
    assert events[-1]["path"] == "database.ini"

    # Подтверждение: восстанавливается только выбранный файл.
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    web_changed = lab.read("web.conf")
    code, out, err = run_cli(capsys, lab, "restore", "database.ini")
    assert code == 0, err
    assert "Различия по строкам" in out and "-port = 5432" in out
    assert "восстановлен из эталона" in out
    assert "Остальные файлы не изменялись." in out
    assert lab.read("database.ini") == DATABASE
    assert lab.read("web.conf") == web_changed
    assert lab.file("cache.cfg").exists()

    code, out, err = run_cli(capsys, lab, "status")
    assert code == 1
    assert "Активные расхождения: 2" in out

    # Повторный запуск: новых обнаружений и уведомлений нет.
    code, out, err = run_cli(capsys, lab, "run", "--once")
    assert code == 0, err
    assert "Обнаружено расхождение" not in out

    code, out, err = run_cli(capsys, lab, "journal", "--json", "-n", "500")
    events = [json.loads(line) for line in out.splitlines() if line.strip()]
    detections = [e for e in events if e["event"] in {"new", "modified", "deleted"}]
    assert len(detections) == 3
    assert sum(1 for e in events if e["event"] == "notification_sent") == 0

    # Принятие изменений в эталон: сначала один файл, затем остаток.
    code, out, err = run_cli(capsys, lab, "accept", "web.conf")
    assert code == 0, err
    assert "Принято в эталон: web.conf" in out
    code, out, err = run_cli(capsys, lab, "status")
    assert code == 1 and "Активные расхождения: 1" in out

    code, out, err = run_cli(capsys, lab, "accept", "--all")
    assert code == 0, err
    assert "Принято в эталон: cache.cfg" in out
    code, out, err = run_cli(capsys, lab, "status")
    assert code == 0 and "Активные расхождения: 0" in out

    code, out, err = run_cli(capsys, lab, "restore", "worker.cfg")
    assert code == 0
    assert "уже соответствует эталону" in out

    code, out, err = run_cli(capsys, lab, "accept", "--all")
    assert code == 0 and "Активных расхождений нет" in out


def test_cli_restore_cancelled_when_file_changes_during_prompt(capsys, lab, monkeypatch):
    lab.load(telegram=False, scan_interval=0.1)
    code, out, err = run_cli(capsys, lab, "init")
    assert code == 0, err
    write_lf(lab.file("web.conf"), WEB.replace("8080", "9090"))
    code, out, err = run_cli(capsys, lab, "run", "--once")
    assert code == 0 and "+    listen 9090;" in out

    def changing_input(prompt: str = "") -> str:
        write_lf(lab.file("web.conf"), WEB.replace("8080", "9191"))
        return "y"

    monkeypatch.setattr("builtins.input", changing_input)
    code, out, err = run_cli(capsys, lab, "restore", "web.conf")
    assert code == 1
    assert "+    listen 9090;" in out
    assert "изменился после показа различий" in err
    assert "Восстановление отменено" in err
    assert lab.read("web.conf") == WEB.replace("8080", "9191")

    code, out, err = run_cli(capsys, lab, "journal", "--json", "-n", "1")
    last = json.loads(out.strip())
    assert last["event"] == "restore_aborted"
    assert last["details"]["reason"] == "file_changed"


def test_cli_run_with_telegram_enabled_requires_credentials(capsys, lab, monkeypatch):
    lab.load(telegram=True, scan_interval=0.1)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    code, out, err = run_cli(capsys, lab, "init")
    assert code == 0, err

    code, out, err = run_cli(capsys, lab, "run", "--once")
    assert code == 1
    assert "Telegram включён" in err
    assert "TELEGRAM_BOT_TOKEN" in err and "TELEGRAM_CHAT_ID" in err
    # Сверка не выполнялась, события не появились.
    store = StateStore(load_config(lab.config_path))
    assert store.status().pending == []


def test_cli_errors(capsys, lab, tmp_path):
    lab.load(telegram=False)
    code, out, err = run_cli(capsys, lab, "accept")
    assert code == 1
    assert "Укажите путь" in err or "Эталон не создан" in err

    code, out, err = run_cli(capsys, lab, "status")
    assert code == 1
    assert "Эталон не создан" in err

    code = main(["--config", str(tmp_path / "missing.yaml"), "init"])
    captured = capsys.readouterr()
    assert code == 1 and "не найден" in captured.err

    code, out, err = run_cli(capsys, lab, "init")
    assert code == 0
    code, out, err = run_cli(capsys, lab, "accept")
    assert code == 1 and "Укажите путь" in err
    code, out, err = run_cli(capsys, lab, "accept", "--all", "web.conf")
    assert code == 1 and "либо пути, либо --all" in err
    code, out, err = run_cli(capsys, lab, "journal", "-n", "0")
    assert code == 1 and "положительным" in err
