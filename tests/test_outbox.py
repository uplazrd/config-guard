from __future__ import annotations

import io

from config_guard.config import load_config
from config_guard.daemon import flush_outbox
from config_guard.errors import TelegramError
from config_guard.store import StateStore
from conftest import apply_three_deviations


class FakeSender:
    def __init__(self, failures: int = 0):
        self.failures = failures
        self.calls: list[str] = []

    def send(self, text: str) -> int:
        self.calls.append(text)
        if self.failures > 0:
            self.failures -= 1
            raise TelegramError("временная ошибка сети")
        return 500 + len(self.calls)


def queued_three(lab):
    cfg = lab.load(telegram=True)
    store = StateStore(cfg)
    store.initialize_baseline()
    apply_three_deviations(lab)
    result = store.reconcile()
    assert len(result.new_incidents) == 3
    return cfg, store


def test_outbox_retries_failed_without_duplicates(lab):
    cfg, store = queued_three(lab)
    sender = FakeSender(failures=2)
    out, err = io.StringIO(), io.StringIO()

    # Первое уведомление и второе падают, третье отправляется.
    assert flush_outbox(cfg, store, sender, out, err, now=1000.0) == 1
    assert len(sender.calls) == 3
    assert len(store.outbox_due(1000.0)) == 0  # первые два отложены до 1005
    rows = store.connect_existing().execute(
        "SELECT id, attempts, next_attempt_at, sent_at, last_error, telegram_message_id "
        "FROM outbox ORDER BY id"
    ).fetchall()
    assert [r["sent_at"] is not None for r in rows] == [False, False, True]
    assert rows[0]["attempts"] == 1 and rows[0]["next_attempt_at"] == 1005.0
    assert rows[1]["attempts"] == 1 and rows[1]["next_attempt_at"] == 1005.0
    assert rows[2]["telegram_message_id"] == 503
    assert "временная ошибка" in rows[0]["last_error"]
    assert "Повтор через 5 с" in err.getvalue()

    # До наступления срока повтора попыток нет.
    assert flush_outbox(cfg, store, sender, out, err, now=1001.0) == 0
    assert len(sender.calls) == 3

    # После срока повтора отправляются только две оставшиеся очереди.
    assert flush_outbox(cfg, store, sender, out, err, now=1005.0) == 2
    assert len(sender.calls) == 5
    assert len(store.outbox_due(0)) == 0

    # Повторный вызов и перезапуск не создают новых отправок.
    assert flush_outbox(cfg, store, sender, out, err, now=2000.0) == 0
    assert len(sender.calls) == 5
    restarted = StateStore(load_config(cfg.source))
    assert restarted.reconcile().new_incidents == []
    assert flush_outbox(cfg, restarted, sender, out, err, now=3000.0) == 0
    assert len(sender.calls) == 5

    stats = restarted.status().notifications
    assert (stats.sent, stats.pending, stats.failed) == (3, 0, 0)
    journal = restarted.read_journal()
    assert sum(1 for e in journal if e["event"] == "notification_sent") == 3
    assert sum(1 for e in journal if e["event"] == "notification_failed") == 2
    sent_entries = [e for e in journal if e["event"] == "notification_sent"]
    assert len({e["incident_id"] for e in sent_entries}) == 3
    for call in sender.calls:
        assert "listen 9090" not in call
        assert "backend = memory" not in call


def test_outbox_uses_exponential_backoff_cap(lab):
    cfg, store = queued_three(lab)
    sender = FakeSender(failures=100)
    out, err = io.StringIO(), io.StringIO()
    now = 1000.0
    expected_delays = [5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0]
    for delay in expected_delays:
        assert flush_outbox(cfg, store, sender, out, err, now=now) == 0
        row = store.connect_existing().execute(
            "SELECT next_attempt_at FROM outbox ORDER BY id LIMIT 1"
        ).fetchone()
        assert row["next_attempt_at"] == now + delay
        now += delay
    assert len(sender.calls) == 3 * len(expected_delays)


def test_outbox_not_filled_when_telegram_disabled(lab):
    cfg = lab.load(telegram=False)
    store = StateStore(cfg)
    store.initialize_baseline()
    apply_three_deviations(lab)
    store.reconcile()
    assert store.outbox_due(0) == []
    sender = FakeSender()
    out, err = io.StringIO(), io.StringIO()
    assert flush_outbox(cfg, store, sender, out, err, now=1000.0) == 0
    assert sender.calls == []
    stats = store.status().notifications
    assert (stats.sent, stats.pending, stats.failed) == (0, 0, 0)
