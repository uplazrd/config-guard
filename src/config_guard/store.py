"""Хранилище эталона, версий, событий и исходящих уведомлений."""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import sqlite3
import stat
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

from filelock import FileLock, Timeout

from .config import Config, WatchedConfig, rel_matches
from .diffutil import line_diff
from .errors import (
    BaselineExists,
    BaselineNotInitialized,
    ConfigGuardError,
    StateCorruptionError,
)
from .telegram import message_for_incident

log = logging.getLogger(__name__)

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    captured_at TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baseline (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    version_id INTEGER NOT NULL REFERENCES versions(id),
    accepted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('new', 'modified', 'deleted')),
    baseline_sha256 TEXT,
    actual_sha256 TEXT,
    actual_size INTEGER,
    actual_mode INTEGER,
    version_id INTEGER REFERENCES versions(id),
    detected_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'resolved')),
    resolved_at TEXT,
    resolution TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_one_pending_per_path
    ON incidents(path) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL UNIQUE REFERENCES incidents(id),
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    sent_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    telegram_message_id INTEGER,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS journal (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    path TEXT,
    incident_id INTEGER,
    details TEXT
);

CREATE INDEX IF NOT EXISTS idx_journal_ts ON journal(ts);
"""


def now_iso(moment: datetime | None = None) -> str:
    return (moment or datetime.now().astimezone()).isoformat(timespec="seconds")


def sha256_hex(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def deviation_type(baseline_sha256: str | None, actual_sha256: str | None) -> str | None:
    if baseline_sha256 is None and actual_sha256 is not None:
        return "new"
    if baseline_sha256 is not None and actual_sha256 is None:
        return "deleted"
    if baseline_sha256 is not None and actual_sha256 is not None and baseline_sha256 != actual_sha256:
        return "modified"
    return None


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        # На некоторых файловых системах fsync каталога не поддерживается.
        pass
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, mode: int) -> None:
    """Атомарно записать файл через временный файл в том же каталоге."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".config-guard-", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, stat.S_IMODE(mode))
        os.replace(tmp, path)
        _fsync_dir(path.parent)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@dataclass(frozen=True)
class FileState:
    sha256: str
    size: int
    mode: int
    mtime_ns: int
    inode: int
    dev: int
    data: bytes = b""

    def fingerprint(self) -> tuple[Any, ...]:
        return (self.sha256, self.size, self.mode, self.mtime_ns, self.inode, self.dev)


def safe_target(root: Path, rel_path: str) -> Path:
    """Вернуть путь внутри root, отклонив выход за каталог и симлинки."""
    pure = PurePosixPath(rel_path)
    if pure.is_absolute() or not pure.parts or any(part in ("", ".", "..") for part in pure.parts):
        raise ConfigGuardError(f"Недопустимый относительный путь: {rel_path!r}")
    root_resolved = root.resolve()
    target = root_resolved.joinpath(*pure.parts)
    parent_resolved = target.parent.resolve(strict=False)
    if parent_resolved != root_resolved and root_resolved not in parent_resolved.parents:
        raise ConfigGuardError(f"Путь выходит за контролируемый каталог: {rel_path}")
    if target.is_symlink():
        raise ConfigGuardError(f"Символические ссылки не поддерживаются: {rel_path}")
    return target


def read_file_state(path: Path) -> FileState | None:
    """Прочитать обычный файл и вернуть снимок; None, если файла нет."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(lst.st_mode):
        raise ConfigGuardError(f"Символические ссылки не поддерживаются: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise ConfigGuardError(f"Не является обычным файлом: {path}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(3):
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ConfigGuardError(f"Символические ссылки не поддерживаются: {path}") from exc
            raise ConfigGuardError(f"Не удалось открыть {path}: {exc.strerror or exc}") from exc
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise ConfigGuardError(f"Не является обычным файлом: {path}")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            after = os.fstat(fd)
        finally:
            os.close(fd)
        data = b"".join(chunks)
        if (
            before.st_size == len(data)
            and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns
            and before.st_ino == after.st_ino
        ):
            return FileState(
                sha256=sha256_hex(data),
                size=len(data),
                mode=stat.S_IMODE(before.st_mode),
                mtime_ns=before.st_mtime_ns,
                inode=before.st_ino,
                dev=before.st_dev,
                data=data,
            )
    raise ConfigGuardError(f"Файл изменяется и не может быть прочитан целиком: {path}")


def scan_files(watched: WatchedConfig) -> dict[str, FileState]:
    """Снять состояние всех подходящих под маски обычных файлов."""
    root = watched.root.resolve()
    result: dict[str, FileState] = {}
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(
            name for name in dirnames if not (current / name).is_symlink()
        )
        for name in sorted(filenames):
            full = current / name
            rel = full.relative_to(root).as_posix()
            if not rel_matches(rel, watched.masks):
                continue
            try:
                if stat.S_ISLNK(os.lstat(full).st_mode):
                    continue
            except FileNotFoundError:
                continue
            state = read_file_state(full)
            if state is not None:
                result[rel] = state
    return result


def snapshot_target(watched: WatchedConfig, rel_path: str) -> tuple[Path, FileState | None]:
    target = safe_target(watched.root, rel_path)
    if target.exists() and target.is_dir():
        raise ConfigGuardError(f"Ожидается файл, а не каталог: {rel_path}")
    return target, read_file_state(target)


@dataclass(frozen=True)
class BaselineEntry:
    path: str
    sha256: str
    size: int
    mode: int
    version_id: int
    accepted_at: str


@dataclass(frozen=True)
class IncidentView:
    id: int
    path: str
    event_type: str
    baseline_sha256: str | None
    actual_sha256: str | None
    version_id: int | None
    detected_at: str
    diff: str
    status: str = "pending"
    resolved_at: str | None = None
    resolution: str | None = None


@dataclass(frozen=True)
class ReconcileResult:
    new_incidents: list[IncidentView]
    resolved: list[dict[str, Any]]


@dataclass(frozen=True)
class NotificationStats:
    sent: int
    pending: int
    failed: int


@dataclass(frozen=True)
class StatusSnapshot:
    baseline: list[BaselineEntry]
    pending: list[IncidentView]
    notifications: NotificationStats


class StateStore:
    def __init__(self, config: Config):
        self.config = config
        self.state_dir = config.state_dir
        self.db_path = self.state_dir / "state.sqlite3"
        self.objects_dir = self.state_dir / "objects"
        self.journal_file = self.state_dir / "journal.jsonl"
        self.operation_lock_path = self.state_dir / "operation.lock"
        self.daemon_lock_path = self.state_dir / "daemon.lock"

    # ------------------------------------------------------------------
    # Каталоги, блокировки и соединения
    # ------------------------------------------------------------------
    def ensure_layout(self) -> None:
        if self.state_dir.exists() and not self.state_dir.is_dir():
            raise ConfigGuardError(f"state_dir не является каталогом: {self.state_dir}")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o750)
        except OSError:
            pass

    @contextmanager
    def operation_lock(self, timeout: float = 30.0) -> Iterator[None]:
        self.ensure_layout()
        lock = FileLock(str(self.operation_lock_path), timeout=timeout)
        try:
            with lock:
                yield
        except Timeout as exc:
            raise ConfigGuardError("Не удалось получить блокировку состояния за 30 секунд") from exc

    def daemon_lock(self) -> FileLock:
        self.ensure_layout()
        return FileLock(str(self.daemon_lock_path), timeout=0)

    def connect(self, *, create_schema: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        if create_schema:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
        return conn

    def connect_existing(self) -> sqlite3.Connection:
        if not self.db_path.is_file():
            raise BaselineNotInitialized("Эталон не создан. Сначала выполните команду init.")
        conn = self.connect()
        self.ensure_initialized(conn)
        return conn

    @staticmethod
    def is_initialized(conn: sqlite3.Connection) -> bool:
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'baseline_initialized'"
            ).fetchone()
        except sqlite3.OperationalError:
            return False
        return bool(row and row["value"] == "1")

    @staticmethod
    def ensure_initialized(conn: sqlite3.Connection) -> None:
        if not StateStore.is_initialized(conn):
            raise BaselineNotInitialized("Эталон не создан. Сначала выполните команду init.")

    # ------------------------------------------------------------------
    # Объекты версий и журнал
    # ------------------------------------------------------------------
    def _blob_path(self, sha256: str) -> Path:
        if not _SHA_RE.fullmatch(sha256):
            raise StateCorruptionError(f"Некорректный SHA-256 в хранилище: {sha256!r}")
        return self.objects_dir / sha256[:2] / sha256

    def save_blob(self, data: bytes, sha256: str | None = None) -> str:
        digest = sha256 or sha256_hex(data)
        if sha256_hex(data) != digest:
            raise StateCorruptionError("SHA-256 не совпадает с содержимым версии")
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        target = self._blob_path(digest)
        if target.is_file():
            return digest
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(target, data, 0o640)
        return digest

    def read_blob(self, sha256: str) -> bytes:
        target = self._blob_path(sha256)
        try:
            data = target.read_bytes()
        except FileNotFoundError as exc:
            raise StateCorruptionError(f"В архиве отсутствует версия {sha256}") from exc
        if sha256_hex(data) != sha256:
            raise StateCorruptionError(f"Повреждена версия {sha256}: контрольная сумма не совпадает")
        return data

    def _insert_version(
        self, conn: sqlite3.Connection, path: str, state: FileState, reason: str, ts: str
    ) -> int:
        self.save_blob(state.data, state.sha256)
        cursor = conn.execute(
            "INSERT INTO versions(path, sha256, size, captured_at, reason) VALUES (?, ?, ?, ?, ?)",
            (path, state.sha256, state.size, ts, reason),
        )
        return int(cursor.lastrowid)

    @staticmethod
    def _journal_row(
        conn: sqlite3.Connection,
        ts: str,
        event: str,
        path: str | None = None,
        incident_id: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        details_json = json.dumps(details, ensure_ascii=False) if details is not None else None
        cursor = conn.execute(
            "INSERT INTO journal(ts, event, path, incident_id, details) VALUES (?, ?, ?, ?, ?)",
            (ts, event, path, incident_id, details_json),
        )
        return {
            "id": int(cursor.lastrowid),
            "ts": ts,
            "event": event,
            "path": path,
            "incident_id": incident_id,
            "details": details,
        }

    def append_journal_file(self, entries: list[dict[str, Any]]) -> None:
        if not entries:
            return
        try:
            self.ensure_layout()
            payload = "".join(json.dumps(entry, ensure_ascii=False) + "\n" for entry in entries)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            fd = os.open(self.journal_file, flags, 0o640)
            try:
                os.write(fd, payload.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            log.warning("Не удалось дописать journal.jsonl: %s", exc)

    @staticmethod
    def _resolve_pending(
        conn: sqlite3.Connection,
        incident_id: int,
        resolution: str,
        ts: str,
    ) -> None:
        conn.execute(
            "UPDATE incidents SET status = 'resolved', resolved_at = ?, resolution = ? "
            "WHERE id = ? AND status = 'pending'",
            (ts, resolution, incident_id),
        )

    # ------------------------------------------------------------------
    # Инициализация эталона
    # ------------------------------------------------------------------
    def initialize_baseline(self) -> list[BaselineEntry]:
        with self.operation_lock():
            self.ensure_layout()
            conn = self.connect(create_schema=True)
            try:
                if self.is_initialized(conn):
                    raise BaselineExists(
                        "Эталон уже создан. Повторная инициализация запрещена; "
                        "для согласованных изменений используйте accept."
                    )
                files = scan_files(self.config.watched)
                if not files:
                    raise ConfigGuardError(
                        "В watched.root нет файлов, подходящих под маски. Эталон не создан."
                    )
                ts = now_iso()
                entries: list[BaselineEntry] = []
                journal_entries: list[dict[str, Any]] = []
                conn.execute("BEGIN IMMEDIATE")
                for path in sorted(files):
                    state = files[path]
                    version_id = self._insert_version(conn, path, state, "baseline", ts)
                    conn.execute(
                        "INSERT INTO baseline(path, sha256, size, mode, version_id, accepted_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (path, state.sha256, state.size, state.mode, version_id, ts),
                    )
                    journal_entries.append(
                        self._journal_row(
                            conn,
                            ts,
                            "baseline_initialized",
                            path,
                            None,
                            {
                                "sha256": state.sha256,
                                "size": state.size,
                                "version_id": version_id,
                            },
                        )
                    )
                    entries.append(
                        BaselineEntry(
                            path=path,
                            sha256=state.sha256,
                            size=state.size,
                            mode=state.mode,
                            version_id=version_id,
                            accepted_at=ts,
                        )
                    )
                conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES ('baseline_initialized', '1')"
                )
                conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', '1')"
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.close()
            self.append_journal_file(journal_entries)
            return entries

    # ------------------------------------------------------------------
    # Обнаружение расхождений
    # ------------------------------------------------------------------
    def reconcile(self) -> ReconcileResult:
        with self.operation_lock():
            conn = self.connect_existing()
            journal_entries: list[dict[str, Any]] = []
            new_incidents: list[IncidentView] = []
            resolved: list[dict[str, Any]] = []
            try:
                actual = scan_files(self.config.watched)
                ts = now_iso()
                conn.execute("BEGIN IMMEDIATE")
                baseline_rows = {
                    row["path"]: row
                    for row in conn.execute("SELECT * FROM baseline ORDER BY path")
                }
                pending_rows = {
                    row["path"]: row
                    for row in conn.execute(
                        "SELECT * FROM incidents WHERE status = 'pending' ORDER BY path"
                    )
                }
                for path in sorted(set(baseline_rows) | set(actual) | set(pending_rows)):
                    base = baseline_rows.get(path)
                    current = actual.get(path)
                    pending = pending_rows.get(path)
                    base_sha = base["sha256"] if base else None
                    actual_sha = current.sha256 if current else None
                    kind = deviation_type(base_sha, actual_sha)

                    if kind is None:
                        if pending is not None:
                            resolution = (
                                "disappeared"
                                if pending["event_type"] == "new" and current is None
                                else "reverted"
                            )
                            self._resolve_pending(conn, pending["id"], resolution, ts)
                            entry = self._journal_row(
                                conn,
                                ts,
                                "resolved",
                                path,
                                pending["id"],
                                {"resolution": resolution, "previous_event": pending["event_type"]},
                            )
                            journal_entries.append(entry)
                            resolved.append(
                                {
                                    "path": path,
                                    "incident_id": pending["id"],
                                    "event_type": pending["event_type"],
                                    "resolution": resolution,
                                }
                            )
                        continue

                    if (
                        pending is not None
                        and pending["event_type"] == kind
                        and pending["actual_sha256"] == actual_sha
                    ):
                        # То же самое расхождение уже зафиксировано и оплачено уведомлением.
                        continue

                    if pending is not None:
                        self._resolve_pending(conn, pending["id"], "superseded", ts)
                        journal_entries.append(
                            self._journal_row(
                                conn,
                                ts,
                                "resolved",
                                path,
                                pending["id"],
                                {
                                    "resolution": "superseded",
                                    "previous_event": pending["event_type"],
                                },
                            )
                        )
                        resolved.append(
                            {
                                "path": path,
                                "incident_id": pending["id"],
                                "event_type": pending["event_type"],
                                "resolution": "superseded",
                            }
                        )

                    baseline_data = self.read_blob(base_sha) if base_sha is not None else None
                    actual_data = current.data if current is not None else None
                    version_id = (
                        self._insert_version(conn, path, current, f"detected:{kind}", ts)
                        if current is not None
                        else None
                    )
                    diff = line_diff(path, baseline_data, actual_data)
                    cursor = conn.execute(
                        "INSERT INTO incidents("
                        "path, event_type, baseline_sha256, actual_sha256, actual_size, actual_mode, "
                        "version_id, detected_at, status"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
                        (
                            path,
                            kind,
                            base_sha,
                            actual_sha,
                            current.size if current else None,
                            current.mode if current else None,
                            version_id,
                            ts,
                        ),
                    )
                    incident_id = int(cursor.lastrowid)
                    journal_entries.append(
                        self._journal_row(
                            conn,
                            ts,
                            kind,
                            path,
                            incident_id,
                            {
                                "baseline_sha256": base_sha,
                                "actual_sha256": actual_sha,
                                "version_id": version_id,
                            },
                        )
                    )
                    if self.config.telegram.enabled:
                        payload = message_for_incident(
                            incident_id=incident_id,
                            path=path,
                            event_type=kind,
                            baseline_sha256=base_sha,
                            actual_sha256=actual_sha,
                            detected_at=ts,
                        )
                        conn.execute(
                            "INSERT INTO outbox(incident_id, payload, created_at, next_attempt_at) "
                            "VALUES (?, ?, ?, 0)",
                            (incident_id, payload, ts),
                        )
                    new_incidents.append(
                        IncidentView(
                            id=incident_id,
                            path=path,
                            event_type=kind,
                            baseline_sha256=base_sha,
                            actual_sha256=actual_sha,
                            version_id=version_id,
                            detected_at=ts,
                            diff=diff,
                        )
                    )
                conn.commit()
            except BaseException:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
            self.append_journal_file(journal_entries)
            return ReconcileResult(new_incidents=new_incidents, resolved=resolved)

    # ------------------------------------------------------------------
    # Исходящая очередь Telegram
    # ------------------------------------------------------------------
    def outbox_due(self, due_at: float | None = None, limit: int = 100) -> list[dict[str, Any]]:
        conn = self.connect_existing()
        try:
            threshold = time.time() if due_at is None else due_at
            rows = conn.execute(
                "SELECT o.*, i.path, i.event_type FROM outbox o "
                "JOIN incidents i ON i.id = o.incident_id "
                "WHERE o.sent_at IS NULL AND o.next_attempt_at <= ? "
                "ORDER BY o.id LIMIT ?",
                (threshold, limit),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def next_outbox_due(self) -> float | None:
        if not self.db_path.is_file():
            return None
        try:
            conn = self.connect()
        except sqlite3.Error:
            return None
        try:
            row = conn.execute(
                "SELECT MIN(next_attempt_at) AS due FROM outbox WHERE sent_at IS NULL"
            ).fetchone()
            return float(row["due"]) if row and row["due"] is not None else None
        except sqlite3.Error:
            return None
        finally:
            conn.close()

    def mark_notification_sent(self, outbox_id: int, message_id: int, ts: str | None = None) -> None:
        ts = ts or now_iso()
        with self.operation_lock():
            conn = self.connect_existing()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT o.id, o.incident_id, i.path, i.event_type, o.sent_at "
                    "FROM outbox o JOIN incidents i ON i.id = o.incident_id WHERE o.id = ?",
                    (outbox_id,),
                ).fetchone()
                if row is None:
                    raise StateCorruptionError(f"В очереди нет уведомления #{outbox_id}")
                if row["sent_at"] is not None:
                    conn.commit()
                    return
                conn.execute(
                    "UPDATE outbox SET sent_at = ?, telegram_message_id = ?, attempts = attempts + 1, "
                    "last_error = NULL WHERE id = ?",
                    (ts, message_id, outbox_id),
                )
                entry = self._journal_row(
                    conn,
                    ts,
                    "notification_sent",
                    row["path"],
                    row["incident_id"],
                    {"outbox_id": outbox_id, "message_id": message_id, "event": row["event_type"]},
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.close()
            self.append_journal_file([entry])

    def mark_notification_failed(
        self,
        outbox_id: int,
        error: str,
        next_attempt_at: float,
        ts: str | None = None,
    ) -> None:
        ts = ts or now_iso()
        safe_error = error[:500]
        with self.operation_lock():
            conn = self.connect_existing()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT o.id, o.incident_id, i.path, o.sent_at "
                    "FROM outbox o JOIN incidents i ON i.id = o.incident_id WHERE o.id = ?",
                    (outbox_id,),
                ).fetchone()
                if row is None:
                    raise StateCorruptionError(f"В очереди нет уведомления #{outbox_id}")
                if row["sent_at"] is not None:
                    conn.commit()
                    return
                conn.execute(
                    "UPDATE outbox SET attempts = attempts + 1, last_error = ?, next_attempt_at = ? "
                    "WHERE id = ?",
                    (safe_error, next_attempt_at, outbox_id),
                )
                entry = self._journal_row(
                    conn,
                    ts,
                    "notification_failed",
                    row["path"],
                    row["incident_id"],
                    {"outbox_id": outbox_id, "error": safe_error},
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.close()
            self.append_journal_file([entry])

    # ------------------------------------------------------------------
    # Чтение статуса и журнала
    # ------------------------------------------------------------------
    @staticmethod
    def _notification_stats(conn: sqlite3.Connection) -> NotificationStats:
        row = conn.execute(
            "SELECT "
            "SUM(CASE WHEN sent_at IS NOT NULL THEN 1 ELSE 0 END) AS sent, "
            "SUM(CASE WHEN sent_at IS NULL THEN 1 ELSE 0 END) AS pending, "
            "SUM(CASE WHEN sent_at IS NULL AND last_error IS NOT NULL THEN 1 ELSE 0 END) AS failed "
            "FROM outbox"
        ).fetchone()
        return NotificationStats(
            sent=int(row["sent"] or 0),
            pending=int(row["pending"] or 0),
            failed=int(row["failed"] or 0),
        )

    def status(self) -> StatusSnapshot:
        conn = self.connect_existing()
        try:
            baseline = [
                BaselineEntry(
                    path=row["path"],
                    sha256=row["sha256"],
                    size=row["size"],
                    mode=row["mode"],
                    version_id=row["version_id"],
                    accepted_at=row["accepted_at"],
                )
                for row in conn.execute("SELECT * FROM baseline ORDER BY path")
            ]
            pending: list[IncidentView] = []
            for row in conn.execute(
                "SELECT * FROM incidents WHERE status = 'pending' ORDER BY path"
            ):
                base_data = (
                    self.read_blob(row["baseline_sha256"])
                    if row["baseline_sha256"] is not None
                    else None
                )
                actual_data = (
                    self.read_blob(row["actual_sha256"])
                    if row["actual_sha256"] is not None
                    else None
                )
                pending.append(
                    IncidentView(
                        id=row["id"],
                        path=row["path"],
                        event_type=row["event_type"],
                        baseline_sha256=row["baseline_sha256"],
                        actual_sha256=row["actual_sha256"],
                        version_id=row["version_id"],
                        detected_at=row["detected_at"],
                        diff=line_diff(row["path"], base_data, actual_data),
                        status=row["status"],
                        resolved_at=row["resolved_at"],
                        resolution=row["resolution"],
                    )
                )
            return StatusSnapshot(
                baseline=baseline,
                pending=pending,
                notifications=self._notification_stats(conn),
            )
        finally:
            conn.close()

    def read_journal(self, limit: int = 50) -> list[dict[str, Any]]:
        conn = self.connect_existing()
        try:
            rows = conn.execute(
                "SELECT * FROM (SELECT * FROM journal ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
                (limit,),
            ).fetchall()
            result: list[dict[str, Any]] = []
            for row in rows:
                details = json.loads(row["details"]) if row["details"] else None
                result.append(
                    {
                        "id": row["id"],
                        "ts": row["ts"],
                        "event": row["event"],
                        "path": row["path"],
                        "incident_id": row["incident_id"],
                        "details": details,
                    }
                )
            return result
        finally:
            conn.close()
