from __future__ import annotations

import os

import pytest

from config_guard.config import load_config
from config_guard.errors import (
    BaselineExists,
    BaselineNotInitialized,
    ConfigGuardError,
    RestoreRaceError,
    StateCorruptionError,
    StaleChangeError,
)
from config_guard.operations import (
    accept_changes,
    apply_restore,
    prepare_restore,
    record_restore_cancelled,
)
from config_guard.store import StateStore, sha256_hex
from conftest import (
    CACHE,
    DATABASE,
    INITIAL,
    WEB,
    apply_three_deviations,
    sha256_file,
    write_lf,
)


def make_store(lab, *, telegram: bool = False):
    cfg = lab.load(telegram=telegram)
    store = StateStore(cfg)
    return cfg, store


def init_store(lab, *, telegram: bool = False):
    cfg, store = make_store(lab, telegram=telegram)
    store.initialize_baseline()
    return cfg, store


def test_init_saves_reference_and_refuses_overwrite(lab):
    cfg, store = init_store(lab)
    entries = store.status().baseline
    assert [e.path for e in entries] == ["database.ini", "web.conf", "worker.cfg"]
    for entry in entries:
        assert entry.sha256 == sha256_file(lab.file(entry.path))
        assert store.read_blob(entry.sha256) == lab.file(entry.path).read_bytes()
    assert store.connect_existing().execute("SELECT COUNT(*) FROM baseline").fetchone()[0] == 3

    # Изменение файла и повторный init не должны перезаписывать эталон.
    write_lf(lab.file("web.conf"), WEB.replace("8080", "9090"))
    with pytest.raises(BaselineExists):
        store.initialize_baseline()
    again = store.status().baseline
    assert [e.sha256 for e in again] == [e.sha256 for e in entries]
    assert again[1].sha256 == sha256_hex(WEB.encode())

    # Новый экземпляр хранилища (как после перезапуска) видит тот же эталон.
    cfg2 = load_config(cfg.source)
    assert [e.sha256 for e in StateStore(cfg2).status().baseline] == [e.sha256 for e in entries]


def test_failed_init_without_matching_files_can_be_retried(lab):
    for file in lab.root.iterdir():
        file.unlink()
    cfg = lab.load()
    store = StateStore(cfg)
    with pytest.raises(ConfigGuardError, match="нет файлов"):
        store.initialize_baseline()
    with pytest.raises(BaselineNotInitialized):
        store.status()

    write_lf(lab.file("web.conf"), WEB)
    entries = store.initialize_baseline()
    assert [e.path for e in entries] == ["web.conf"]


def test_reconcile_detects_three_deviations_saves_versions_and_deduplicates(lab):
    cfg, store = init_store(lab, telegram=True)
    apply_three_deviations(lab)

    result = store.reconcile()
    by_path = {inc.path: inc for inc in result.new_incidents}
    assert set(by_path) == {"web.conf", "database.ini", "cache.cfg"}
    assert by_path["web.conf"].event_type == "modified"
    assert by_path["database.ini"].event_type == "deleted"
    assert by_path["cache.cfg"].event_type == "new"
    assert result.resolved == []

    web = by_path["web.conf"]
    assert "-    listen 8080;" in web.diff
    assert "+    listen 9090;" in web.diff
    assert web.baseline_sha256 == sha256_hex(WEB.encode())
    assert web.actual_sha256 == sha256_hex(WEB.replace("8080", "9090").encode())
    assert store.read_blob(web.actual_sha256) == WEB.replace("8080", "9090").encode()

    db = by_path["database.ini"]
    assert db.actual_sha256 is None
    assert "-port = 5432" in db.diff
    assert db.version_id is None

    cache = by_path["cache.cfg"]
    assert cache.baseline_sha256 is None
    assert "+backend = memory" in cache.diff
    assert store.read_blob(cache.actual_sha256) == CACHE.encode()

    # Очередь: ровно одно уведомление на изменение, без содержимого и diff.
    queued = store.outbox_due(0)
    assert len(queued) == 3
    payloads = [row["payload"] for row in queued]
    joined = "\n".join(payloads)
    assert "9090" not in joined
    assert "backend = memory" not in joined
    assert "postgresql" not in joined
    assert "listen 8080" not in joined
    for payload in payloads:
        assert "SHA-256" in payload
        assert "Путь:" in payload

    detection = [
        e for e in store.read_journal() if e["event"] in {"new", "modified", "deleted"}
    ]
    assert {(e["event"], e["path"]) for e in detection} == {
        ("modified", "web.conf"),
        ("deleted", "database.ini"),
        ("new", "cache.cfg"),
    }
    assert all(e["ts"] and e["incident_id"] for e in detection)

    # Повторная сверка и "перезапуск" не создают новых событий и уведомлений.
    second = store.reconcile()
    assert second.new_incidents == [] and second.resolved == []
    restarted = StateStore(load_config(cfg.source))
    third = restarted.reconcile()
    assert third.new_incidents == [] and third.resolved == []
    assert len(restarted.outbox_due(0)) == 3
    assert len(restarted.status().pending) == 3


def test_reconcile_supersedes_and_resolves_without_extra_notifications(lab):
    cfg, store = init_store(lab, telegram=True)

    write_lf(lab.file("web.conf"), WEB.replace("8080", "9090"))
    first = store.reconcile()
    first_id = first.new_incidents[0].id

    write_lf(lab.file("web.conf"), WEB.replace("8080", "9191"))
    second = store.reconcile()
    assert [x["incident_id"] for x in second.resolved] == [first_id]
    assert second.resolved[0]["resolution"] == "superseded"
    assert len(second.new_incidents) == 1 and second.new_incidents[0].id != first_id
    second_id = second.new_incidents[0].id
    assert "+    listen 9191;" in second.new_incidents[0].diff

    reasons = [
        row["reason"]
        for row in store.connect_existing().execute(
            "SELECT reason FROM versions WHERE path = 'web.conf' ORDER BY id"
        )
    ]
    assert reasons.count("detected:modified") == 2

    # Возврат к эталону вручную закрывает расхождение, но не шлёт уведомление.
    write_lf(lab.file("web.conf"), WEB)
    reverted = store.reconcile()
    assert reverted.new_incidents == []
    assert reverted.resolved == [
        {
            "path": "web.conf",
            "incident_id": second_id,
            "event_type": "modified",
            "resolution": "reverted",
        }
    ]
    assert store.status().pending == []
    assert len(store.outbox_due(0)) == 2

    # Новое изменение после возврата - новое событие и новое уведомление.
    write_lf(lab.file("web.conf"), WEB.replace("8080", "9292"))
    third = store.reconcile()
    assert len(third.new_incidents) == 1
    assert len(store.outbox_due(0)) == 3

    write_lf(lab.file("cache.cfg"), CACHE)
    fourth = store.reconcile()
    cache_id = fourth.new_incidents[0].id
    write_lf(lab.file("cache.cfg"), CACHE)
    assert store.reconcile().new_incidents == []
    lab.file("cache.cfg").unlink()
    removed = store.reconcile()
    assert removed.new_incidents == []
    assert removed.resolved[0]["incident_id"] == cache_id
    assert removed.resolved[0]["resolution"] == "disappeared"

    # modified -> deleted - тоже новое событие, старое закрывается как superseded.
    lab.file("web.conf").unlink()
    fifth = store.reconcile()
    assert fifth.new_incidents[0].event_type == "deleted"
    assert fifth.resolved[0]["resolution"] == "superseded"
    assert len(store.outbox_due(0)) == 5
    assert len(store.status().pending) == 1


def test_restore_deleted_modified_new_files_and_only_selected(lab):
    cfg, store = init_store(lab, telegram=True)
    apply_three_deviations(lab)
    store.reconcile()
    original_worker = lab.read("worker.cfg")

    # 1. Удалённый файл.
    plan = prepare_restore(cfg, store, "database.ini")
    assert plan.event_type == "deleted"
    assert plan.current_fingerprint is None
    assert "-port = 5432" in plan.diff
    outcome = apply_restore(cfg, store, plan)
    assert outcome.restored_sha256 == sha256_hex(DATABASE.encode())
    assert outcome.saved_version_id is None
    assert lab.read("database.ini") == DATABASE
    assert "listen 9090" in lab.read("web.conf")
    assert lab.file("cache.cfg").exists()
    assert lab.read("worker.cfg") == original_worker
    assert [i.path for i in store.status().pending] == ["cache.cfg", "web.conf"]

    # 2. Изменённый файл: текущая версия сохраняется до перезаписи.
    plan = prepare_restore(cfg, store, "web.conf")
    assert plan.event_type == "modified"
    assert "-    listen 8080;" in plan.diff and "+    listen 9090;" in plan.diff
    outcome = apply_restore(cfg, store, plan)
    assert outcome.restored_sha256 == sha256_hex(WEB.encode())
    assert outcome.saved_version_id is not None
    assert lab.read("web.conf") == WEB
    row = store.connect_existing().execute(
        "SELECT sha256, reason FROM versions WHERE id = ?", (outcome.saved_version_id,)
    ).fetchone()
    assert row["reason"] == "before_restore"
    assert store.read_blob(row["sha256"]) == WEB.replace("8080", "9090").encode()
    assert [i.path for i in store.status().pending] == ["cache.cfg"]

    # 3. Новый файл: сохраняем текущую версию и удаляем только его.
    plan = prepare_restore(cfg, store, "cache.cfg")
    assert plan.event_type == "new"
    assert "+backend = memory" in plan.diff
    outcome = apply_restore(cfg, store, plan)
    assert outcome.restored_sha256 is None
    assert outcome.saved_version_id is not None
    assert not lab.file("cache.cfg").exists()
    row = store.connect_existing().execute(
        "SELECT sha256, reason FROM versions WHERE id = ?", (outcome.saved_version_id,)
    ).fetchone()
    assert row["reason"] == "before_restore"
    assert store.read_blob(row["sha256"]) == CACHE.encode()

    status = store.status()
    assert status.pending == []
    assert [b.path for b in status.baseline] == ["database.ini", "web.conf", "worker.cfg"]
    assert status.notifications.sent == 0 and status.notifications.pending == 3

    # Восстановление и повторная сверка не создают новых событий/уведомлений.
    result = store.reconcile()
    assert result.new_incidents == [] and result.resolved == []
    assert len(store.outbox_due(0)) == 3
    events = [e["event"] for e in store.read_journal()]
    assert events.count("restored") == 3
    current_reasons = [
        row["reason"]
        for row in store.connect_existing().execute(
            "SELECT reason FROM versions WHERE reason = 'before_restore'"
        )
    ]
    assert len(current_reasons) == 2  # у удалённого файла текущей версии не было


def test_restore_no_deviation_and_cancel_is_journaled(lab):
    cfg, store = init_store(lab)
    plan = prepare_restore(cfg, store, "worker.cfg")
    assert plan.event_type is None and plan.diff == ""
    with pytest.raises(ConfigGuardError, match="уже соответствует"):
        apply_restore(cfg, store, plan)

    write_lf(lab.file("web.conf"), WEB.replace("8080", "9090"))
    store.reconcile()
    plan = prepare_restore(cfg, store, "web.conf")
    record_restore_cancelled(cfg, store, plan)
    assert lab.read("web.conf") == WEB.replace("8080", "9090")
    last = store.read_journal()[-1]
    assert last["event"] == "restore_cancelled" and last["path"] == "web.conf"


def test_restore_cancelled_if_file_changed_after_diff(lab):
    cfg, store = init_store(lab, telegram=True)
    write_lf(lab.file("web.conf"), WEB.replace("8080", "9090"))
    store.reconcile()
    plan = prepare_restore(cfg, store, "web.conf")

    # Файл меняется после показа diff, до подтверждения.
    write_lf(lab.file("web.conf"), WEB.replace("8080", "9191"))
    with pytest.raises(RestoreRaceError, match="изменился после показа"):
        apply_restore(cfg, store, plan)
    assert lab.read("web.conf") == WEB.replace("8080", "9191")
    last = store.read_journal()[-1]
    assert last["event"] == "restore_aborted"
    assert last["details"]["reason"] == "file_changed"

    # Агент увидит новое состояние как новое событие, старое будет superseded.
    result = store.reconcile()
    assert len(result.new_incidents) == 1
    assert "+    listen 9191;" in result.new_incidents[0].diff
    assert result.resolved[0]["resolution"] == "superseded"
    assert len(store.outbox_due(0)) == 2

    # Изменение только метаданных (mtime) при том же содержимом тоже отменяет восстановление.
    plan = prepare_restore(cfg, store, "web.conf")
    path = lab.file("web.conf")
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
    with pytest.raises(RestoreRaceError, match="изменился после показа"):
        apply_restore(cfg, store, plan)
    assert lab.read("web.conf") == WEB.replace("8080", "9191")


def test_restore_cancelled_if_baseline_changed_after_diff(lab):
    cfg, store = init_store(lab)
    write_lf(lab.file("web.conf"), WEB.replace("8080", "9090"))
    store.reconcile()
    plan = prepare_restore(cfg, store, "web.conf")

    accepted = accept_changes(cfg, store, ["web.conf"])
    assert accepted[0].new_sha256 == sha256_hex(WEB.replace("8080", "9090").encode())
    with pytest.raises(RestoreRaceError, match="Эталон"):
        apply_restore(cfg, store, plan)
    assert lab.read("web.conf") == WEB.replace("8080", "9090")
    last = store.read_journal()[-1]
    assert last["event"] == "restore_aborted"
    assert last["details"]["reason"] == "baseline_changed"


def test_accept_updates_baseline_and_does_not_notify_or_affect_others(lab):
    cfg, store = init_store(lab, telegram=True)
    apply_three_deviations(lab)
    store.reconcile()
    assert len(store.outbox_due(0)) == 3

    accepted = accept_changes(cfg, store, ["web.conf"])
    assert [a.path for a in accepted] == ["web.conf"]
    assert accepted[0].old_sha256 == sha256_hex(WEB.encode())
    assert accepted[0].new_sha256 == sha256_hex(WEB.replace("8080", "9090").encode())
    status = store.status()
    assert [b.path for b in status.baseline] == ["database.ini", "web.conf", "worker.cfg"]
    assert {b.path: b.sha256 for b in status.baseline}["web.conf"] == sha256_file(lab.file("web.conf"))
    assert [i.path for i in status.pending] == ["cache.cfg", "database.ini"]
    assert len(store.outbox_due(0)) == 3
    assert store.reconcile().new_incidents == []

    # Файл изменился после обнаружения - accept отклоняется без частичных изменений.
    write_lf(lab.file("cache.cfg"), CACHE.replace("memory", "disk"))
    with pytest.raises(StaleChangeError, match="изменилось после обнаружения"):
        accept_changes(cfg, store, ["cache.cfg", "database.ini"])
    assert [i.path for i in store.status().pending] == ["cache.cfg", "database.ini"]

    new_cache = store.reconcile()
    assert new_cache.new_incidents[0].path == "cache.cfg"
    assert "+backend = disk" in new_cache.new_incidents[0].diff
    assert len(store.outbox_due(0)) == 4

    accepted = accept_changes(cfg, store, ["cache.cfg", "database.ini"])
    assert [(a.path, a.event_type) for a in accepted] == [
        ("cache.cfg", "new"),
        ("database.ini", "deleted"),
    ]
    assert accepted[1].old_sha256 == sha256_hex(DATABASE.encode())
    assert accepted[1].new_sha256 is None
    status = store.status()
    assert status.pending == []
    assert [b.path for b in status.baseline] == ["cache.cfg", "web.conf", "worker.cfg"]
    assert len(store.outbox_due(0)) == 4

    # После перезапуска эталон сохраняется, повторных событий нет.
    restarted = StateStore(load_config(cfg.source))
    assert restarted.reconcile().new_incidents == []
    assert [b.path for b in restarted.status().baseline] == ["cache.cfg", "web.conf", "worker.cfg"]
    accepted_events = [e for e in restarted.read_journal() if e["event"] == "accepted"]
    assert len(accepted_events) == 3

    assert accept_changes(cfg, store, accept_all=True) == []
    with pytest.raises(ConfigGuardError, match="нет активного расхождения"):
        accept_changes(cfg, store, ["web.conf"])
    with pytest.raises(ConfigGuardError):
        accept_changes(cfg, store, ["../outside.conf"])


def test_accept_all_can_remove_all_baseline_files_but_reference_stays_initialized(lab):
    cfg, store = init_store(lab)
    for name in INITIAL:
        lab.file(name).unlink()
    result = store.reconcile()
    assert len(result.new_incidents) == 3
    accepted = accept_changes(cfg, store, accept_all=True)
    assert len(accepted) == 3
    status = store.status()
    assert status.baseline == [] and status.pending == []
    with pytest.raises(BaselineExists):
        store.initialize_baseline()


def test_missing_or_corrupted_versions_are_reported(lab):
    cfg, store = init_store(lab)
    apply_three_deviations(lab)
    store.reconcile()
    web = [i for i in store.status().pending if i.path == "web.conf"][0]
    assert web.actual_sha256 is not None
    store._blob_path(web.actual_sha256).write_bytes(b"corrupted")
    with pytest.raises(StateCorruptionError, match="Повреждена версия"):
        store.read_blob(web.actual_sha256)
    with pytest.raises(StateCorruptionError):
        store.status()
