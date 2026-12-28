"""Режим агента: наблюдение за файлами, сверка и отправка уведомлений."""

from __future__ import annotations

import signal
import sys
import threading
import time
from typing import Any, TextIO

from filelock import Timeout
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .config import Config, EVENT_LABELS
from .errors import ConfigGuardError, TelegramError
from .store import IncidentView, StateStore, now_iso
from .telegram import sender_from_env

_WATCH_EVENTS = {"created", "modified", "deleted", "moved", "closed"}


def print_incident(out: TextIO, incident: IncidentView) -> None:
    label = EVENT_LABELS.get(incident.event_type, incident.event_type)
    out.write(
        f"[{incident.detected_at}] Обнаружено расхождение #{incident.id}: "
        f"{incident.event_type} ({label}) - {incident.path}\n"
    )
    if incident.diff:
        out.write(incident.diff)
        if not incident.diff.endswith("\n"):
            out.write("\n")
    else:
        out.write("(построчных различий нет)\n")
    out.flush()


def flush_outbox(
    config: Config,
    store: StateStore,
    sender: Any | None,
    out: TextIO,
    err: TextIO,
    *,
    now: float | None = None,
) -> int:
    """Отправить положенные в очередь уведомления; вернуть число отправленных."""
    if not config.telegram.enabled or sender is None:
        return 0
    current_time = time.time() if now is None else now
    sent = 0
    for item in store.outbox_due(current_time):
        try:
            message_id = sender.send(item["payload"])
        except TelegramError as exc:
            attempts = int(item["attempts"]) + 1
            delay = min(300, 5 * (2 ** min(attempts - 1, 6)))
            store.mark_notification_failed(item["id"], str(exc), current_time + delay)
            err.write(
                f"[{now_iso()}] Не удалось отправить уведомление #{item['id']} "
                f"(событие #{item['incident_id']}, {item['path']}): {exc}. "
                f"Повтор через {delay} с.\n"
            )
            err.flush()
        else:
            store.mark_notification_sent(item["id"], int(message_id))
            sent += 1
            out.write(
                f"[{now_iso()}] Уведомление Telegram отправлено: событие "
                f"#{item['incident_id']} ({item['path']}), message_id={message_id}\n"
            )
            out.flush()
    return sent


def process_cycle(
    config: Config,
    store: StateStore,
    sender: Any | None,
    out: TextIO,
    err: TextIO,
) -> int:
    """Одна сверка: обнаружить расхождения, показать diff, отправить очередь."""
    result = store.reconcile()
    for incident in result.new_incidents:
        print_incident(out, incident)
    for resolved in result.resolved:
        out.write(
            f"[{now_iso()}] Расхождение #{resolved['incident_id']} закрыто: "
            f"{resolved['path']} ({resolved['resolution']})\n"
        )
    if result.resolved:
        out.flush()
    return flush_outbox(config, store, sender, out, err)


class _ChangeHandler(FileSystemEventHandler):
    def __init__(self, wake: threading.Event):
        super().__init__()
        self._wake = wake

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.event_type in _WATCH_EVENTS:
            self._wake.set()


def _acquire_daemon_lock(store: StateStore) -> Any:
    lock = store.daemon_lock()
    try:
        lock.acquire(timeout=0)
    except Timeout as exc:
        raise ConfigGuardError("Агент уже запущен для этого state_dir") from exc
    return lock


def run_agent(
    config: Config,
    *,
    once: bool = False,
    out: TextIO | None = None,
    err: TextIO | None = None,
    sender: Any | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    """Запустить разовую проверку или демон до SIGTERM/SIGINT."""
    out = out or sys.stdout
    err = err or sys.stderr
    store = StateStore(config)

    # Проверяем эталон и (при необходимости) доступ к Telegram до запуска цикла.
    probe = store.connect_existing()
    probe.close()
    if config.telegram.enabled and sender is None:
        sender = sender_from_env(config)
    if not config.telegram.enabled:
        sender = None

    # Один отправитель на state_dir: это защищает и от двух служб,
    # и от одновременной отправки очереди командой run --once.
    lock = _acquire_daemon_lock(store)
    if once:
        try:
            process_cycle(config, store, sender, out, err)
        finally:
            lock.release()
        return 0

    wake = threading.Event()
    stop = stop_event or threading.Event()
    handler = _ChangeHandler(wake)
    observer = Observer()
    previous_handlers: dict[int, Any] = {}
    observer_started = False
    try:
        observer.schedule(handler, str(config.watched.root), recursive=True)
        observer.start()
        observer_started = True
        out.write(
            f"[{now_iso()}] Агент запущен: каталог {config.watched.root}, "
            f"маски {', '.join(config.watched.masks)}, "
            f"интервал {config.scan_interval_seconds:g} с, "
            f"Telegram {'включён' if config.telegram.enabled else 'выключен'}\n"
        )
        out.flush()

        def request_stop(signum: int, _frame: Any) -> None:
            stop.set()
            wake.set()

        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGINT):
                try:
                    previous_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, request_stop)
                except (ValueError, OSError):
                    pass

        last_cycle = time.monotonic()
        process_cycle(config, store, sender, out, err)
        last_cycle = time.monotonic()

        while not stop.is_set():
            periodic_remaining = max(
                0.0, last_cycle + config.scan_interval_seconds - time.monotonic()
            )
            timeout = periodic_remaining
            if config.telegram.enabled and sender is not None:
                due = store.next_outbox_due()
                if due is not None:
                    timeout = min(timeout, max(0.0, due - time.time()))
            triggered = wake.wait(timeout)
            if stop.is_set():
                break
            if triggered:
                wake.clear()
                if config.debounce_seconds > 0:
                    stop.wait(config.debounce_seconds)
                if stop.is_set():
                    break
            try:
                process_cycle(config, store, sender, out, err)
            except ConfigGuardError as exc:
                err.write(f"[{now_iso()}] Ошибка цикла проверки: {exc}\n")
                err.flush()
            last_cycle = time.monotonic()
    finally:
        for sig, previous in previous_handlers.items():
            try:
                signal.signal(sig, previous)
            except (ValueError, OSError):
                pass
        if observer_started:
            observer.stop()
            observer.join(timeout=5)
        lock.release()
        out.write(f"[{now_iso()}] Агент остановлен\n")
        out.flush()
    return 0
