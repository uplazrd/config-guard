"""Прикладные операции: восстановление файла и принятие изменений."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from .config import Config, normalize_rel_path, rel_matches
from .diffutil import line_diff
from .errors import ConfigGuardError, RestoreRaceError, StateCorruptionError, StaleChangeError
from .store import (
    FileState,
    StateStore,
    atomic_write_bytes,
    deviation_type,
    now_iso,
    safe_target,
    sha256_hex,
    snapshot_target,
)


@dataclass(frozen=True)
class RestorePlan:
    path: str
    event_type: str | None
    baseline_sha256: str | None
    baseline_marker: tuple[str, int, int] | None
    current_sha256: str | None
    current_size: int | None
    current_mode: int | None
    current_fingerprint: tuple[Any, ...] | None
    diff: str


@dataclass(frozen=True)
class RestoreOutcome:
    path: str
    event_type: str
    restored_sha256: str | None
    saved_version_id: int | None
    incident_id: int | None


@dataclass(frozen=True)
class AcceptResult:
    path: str
    event_type: str
    old_sha256: str | None
    new_sha256: str | None
    journal_event_id: int


def _normalize_watched_path(config: Config, raw_path: str) -> str:
    rel = normalize_rel_path(config.watched.root, raw_path)
    if not rel_matches(rel, config.watched.masks):
        raise ConfigGuardError(f"Путь не подходит под маски watched.masks: {rel}")
    return rel


def _baseline_marker(row: Any | None) -> tuple[str, int, int] | None:
    if row is None:
        return None
    return (row["sha256"], int(row["size"]), int(row["mode"]))


def prepare_restore(config: Config, store: StateStore, raw_path: str) -> RestorePlan:
    """Рассчитать diff для одного пути, ничего не изменяя на диске."""
    rel = _normalize_watched_path(config, raw_path)
    with store.operation_lock():
        conn = store.connect_existing()
        try:
            base = conn.execute("SELECT * FROM baseline WHERE path = ?", (rel,)).fetchone()
            _, current = snapshot_target(config.watched, rel)
            base_sha = base["sha256"] if base is not None else None
            actual_sha = current.sha256 if current is not None else None
            kind = deviation_type(base_sha, actual_sha)
            if kind is None:
                diff = ""
            else:
                baseline_data = store.read_blob(base_sha) if base_sha is not None else None
                current_data = current.data if current is not None else None
                diff = line_diff(rel, baseline_data, current_data)
            return RestorePlan(
                path=rel,
                event_type=kind,
                baseline_sha256=base_sha,
                baseline_marker=_baseline_marker(base),
                current_sha256=actual_sha,
                current_size=current.size if current is not None else None,
                current_mode=current.mode if current is not None else None,
                current_fingerprint=current.fingerprint() if current is not None else None,
                diff=diff,
            )
        finally:
            conn.close()


def apply_restore(config: Config, store: StateStore, plan: RestorePlan) -> RestoreOutcome:
    """Проверить гонку изменений, сохранить текущую версию и восстановить файл."""
    if plan.event_type is None:
        raise ConfigGuardError(f"Файл {plan.path} уже соответствует эталону")
    with store.operation_lock():
        conn = store.connect_existing()
        try:
            conn.execute("BEGIN IMMEDIATE")
            base = conn.execute("SELECT * FROM baseline WHERE path = ?", (plan.path,)).fetchone()
            _, current = snapshot_target(config.watched, plan.path)
            current_fp = current.fingerprint() if current is not None else None
            ts = now_iso()

            def abort(reason: str, message: str) -> None:
                entry = store._journal_row(
                    conn,
                    ts,
                    "restore_aborted",
                    plan.path,
                    None,
                    {"reason": reason, "event_type": plan.event_type},
                )
                conn.commit()
                store.append_journal_file([entry])
                raise RestoreRaceError(message)

            if _baseline_marker(base) != plan.baseline_marker:
                abort(
                    "baseline_changed",
                    "Эталон для этого файла изменился после показа различий. "
                    "Восстановление отменено; повторите команду.",
                )
            if current_fp != plan.current_fingerprint:
                abort(
                    "file_changed",
                    "Файл изменился после показа различий. Восстановление отменено; "
                    "повторите команду.",
                )
            live_kind = deviation_type(
                base["sha256"] if base is not None else None,
                current.sha256 if current is not None else None,
            )
            if live_kind != plan.event_type:
                abort(
                    "state_changed",
                    "Состояние файла изменилось после показа различий. Восстановление отменено.",
                )

            pending = conn.execute(
                "SELECT id FROM incidents WHERE path = ? AND status = 'pending'", (plan.path,)
            ).fetchone()
            incident_id = int(pending["id"]) if pending is not None else None

            # Текущая версия сохраняется до любых изменений на диске.
            saved_version_id = (
                store._insert_version(conn, plan.path, current, "before_restore", ts)
                if current is not None
                else None
            )

            if plan.event_type == "new":
                target = safe_target(config.watched.root, plan.path)
                try:
                    os.unlink(target)
                except FileNotFoundError:
                    abort(
                        "file_changed",
                        "Файл удалён после показа различий. Восстановление отменено; повторите команду.",
                    )
                except OSError as exc:
                    raise ConfigGuardError(
                        f"Не удалось удалить {plan.path}: {exc.strerror or exc}"
                    ) from exc
                restored_sha = None
            else:
                assert base is not None
                baseline_data = store.read_blob(base["sha256"])
                if sha256_hex(baseline_data) != base["sha256"]:
                    raise StateCorruptionError("Контрольная сумма эталонной версии не совпадает")
                target = safe_target(config.watched.root, plan.path)
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    # Повторная проверка после создания каталогов.
                    target = safe_target(config.watched.root, plan.path)
                    atomic_write_bytes(target, baseline_data, int(base["mode"]))
                except OSError as exc:
                    raise ConfigGuardError(
                        f"Не удалось записать {plan.path}: {exc.strerror or exc}"
                    ) from exc
                restored_sha = base["sha256"]

            after = snapshot_target(config.watched, plan.path)[1]
            after_sha = after.sha256 if after is not None else None
            if after_sha != restored_sha:
                raise StateCorruptionError("Проверка файла после восстановления не пройдена")

            if incident_id is not None:
                store._resolve_pending(conn, incident_id, "restored", ts)
            entry = store._journal_row(
                conn,
                ts,
                "restored",
                plan.path,
                incident_id,
                {
                    "event_type": plan.event_type,
                    "old_sha256": plan.current_sha256,
                    "new_sha256": restored_sha,
                    "saved_version_id": saved_version_id,
                },
            )
            conn.commit()
        except RestoreRaceError:
            raise
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

        store.append_journal_file([entry])
        return RestoreOutcome(
            path=plan.path,
            event_type=plan.event_type,
            restored_sha256=restored_sha,
            saved_version_id=saved_version_id,
            incident_id=incident_id,
        )


def record_restore_cancelled(config: Config, store: StateStore, plan: RestorePlan) -> None:
    """Записать в журнал отказ пользователя от восстановления."""
    with store.operation_lock():
        conn = store.connect_existing()
        try:
            conn.execute("BEGIN IMMEDIATE")
            pending = conn.execute(
                "SELECT id FROM incidents WHERE path = ? AND status = 'pending'", (plan.path,)
            ).fetchone()
            entry = store._journal_row(
                conn,
                now_iso(),
                "restore_cancelled",
                plan.path,
                int(pending["id"]) if pending is not None else None,
                {"event_type": plan.event_type},
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
        store.append_journal_file([entry])


def accept_changes(
    config: Config,
    store: StateStore,
    raw_paths: list[str] | None = None,
    *,
    accept_all: bool = False,
) -> list[AcceptResult]:
    """Принять текущие согласованные расхождения в новый эталон."""
    if not accept_all and not raw_paths:
        raise ConfigGuardError("Укажите путь или используйте --all")

    with store.operation_lock():
        conn = store.connect_existing()
        try:
            pending_rows = {
                row["path"]: row
                for row in conn.execute("SELECT * FROM incidents WHERE status = 'pending' ORDER BY path")
            }
            baseline_rows = {
                row["path"]: row
                for row in conn.execute("SELECT * FROM baseline ORDER BY path")
            }
            if accept_all:
                selected = sorted(pending_rows)
                if not selected:
                    return []
            else:
                selected = []
                assert raw_paths is not None
                for raw in raw_paths:
                    rel = _normalize_watched_path(config, raw)
                    if rel not in pending_rows:
                        raise ConfigGuardError(f"Для {rel} нет активного расхождения")
                    if rel not in selected:
                        selected.append(rel)

            # Сначала проверяем все пути: при устаревшем расхождении не меняем ничего.
            validated: list[tuple[Any, FileState | None]] = []
            for rel in selected:
                row = pending_rows[rel]
                base = baseline_rows.get(rel)
                _, current = snapshot_target(config.watched, rel)
                base_sha = base["sha256"] if base is not None else None
                actual_sha = current.sha256 if current is not None else None
                kind = deviation_type(base_sha, actual_sha)
                if kind != row["event_type"] or actual_sha != row["actual_sha256"]:
                    raise StaleChangeError(
                        f"Состояние {rel} изменилось после обнаружения. "
                        "Дождитесь следующей проверки агентом и повторите команду."
                    )
                validated.append((row, current))

            ts = now_iso()
            journal_entries: list[dict[str, Any]] = []
            results: list[AcceptResult] = []
            conn.execute("BEGIN IMMEDIATE")
            for row, current in validated:
                rel = row["path"]
                base = baseline_rows.get(rel)
                old_sha = base["sha256"] if base is not None else None
                if row["event_type"] == "deleted":
                    conn.execute("DELETE FROM baseline WHERE path = ?", (rel,))
                    new_sha = None
                else:
                    assert current is not None
                    version_id = store._insert_version(conn, rel, current, "accepted", ts)
                    conn.execute(
                        "INSERT INTO baseline(path, sha256, size, mode, version_id, accepted_at) "
                        "VALUES (?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(path) DO UPDATE SET sha256 = excluded.sha256, "
                        "size = excluded.size, mode = excluded.mode, "
                        "version_id = excluded.version_id, accepted_at = excluded.accepted_at",
                        (rel, current.sha256, current.size, current.mode, version_id, ts),
                    )
                    new_sha = current.sha256
                store._resolve_pending(conn, int(row["id"]), "accepted", ts)
                entry = store._journal_row(
                    conn,
                    ts,
                    "accepted",
                    rel,
                    int(row["id"]),
                    {
                        "event_type": row["event_type"],
                        "old_sha256": old_sha,
                        "new_sha256": new_sha,
                    },
                )
                journal_entries.append(entry)
                results.append(
                    AcceptResult(
                        path=rel,
                        event_type=row["event_type"],
                        old_sha256=old_sha,
                        new_sha256=new_sha,
                        journal_event_id=int(entry["id"]),
                    )
                )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
        store.append_journal_file(journal_entries)
        return results
