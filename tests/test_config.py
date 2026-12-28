from __future__ import annotations

from pathlib import Path

import pytest

from config_guard.config import load_config, normalize_rel_path, rel_matches
from config_guard.diffutil import line_diff
from config_guard.errors import ConfigError


def test_rel_matches_by_basename_and_relative_path():
    masks = ["*.conf", "nginx/*.inc"]
    assert rel_matches("web.conf", masks)
    assert rel_matches("nested/web.conf", masks)
    assert rel_matches("nginx/upstream.inc", masks)
    assert not rel_matches("database.ini", ["*.conf"])
    assert not rel_matches("other/upstream.inc", ["nginx/*.inc"])


def test_normalize_rel_path_accepts_relative_and_absolute(lab):
    assert normalize_rel_path(lab.root, "web.conf") == "web.conf"
    assert normalize_rel_path(lab.root, "sub/../web.conf") == "web.conf"
    assert normalize_rel_path(lab.root, str(lab.root / "web.conf")) == "web.conf"
    with pytest.raises(ConfigError):
        normalize_rel_path(lab.root, "../outside.conf")
    with pytest.raises(ConfigError):
        normalize_rel_path(lab.root, str(lab.tmp_path / "outside.conf"))
    with pytest.raises(ConfigError):
        normalize_rel_path(lab.root, ".")


def test_load_config_rejects_unknown_keys_and_overlapping_dirs(lab):
    lab.write_config(unknown_key=True)
    with pytest.raises(ConfigError, match="неизвестные параметры"):
        load_config(lab.config_path)

    lab.write_config(state_dir=lab.root / "state")
    with pytest.raises(ConfigError, match="не должны совпадать"):
        load_config(lab.config_path)

    lab.write_config(masks=["../*.conf"])
    with pytest.raises(ConfigError, match="недопустимая маска"):
        load_config(lab.config_path)


def test_load_config_valid(lab):
    cfg = lab.load(telegram=True, masks=["*.conf", "sub/*.ini"], scan_interval=2.5, debounce=0.1)
    assert cfg.watched.root == lab.root.resolve()
    assert cfg.watched.masks == ("*.conf", "sub/*.ini")
    assert cfg.state_dir == lab.state_dir.resolve()
    assert cfg.telegram.enabled is True
    assert cfg.scan_interval_seconds == 2.5
    assert cfg.debounce_seconds == 0.1


def test_load_config_missing_root(tmp_path, lab):
    lab.write_config()
    for p in lab.root.iterdir():
        p.unlink()
    lab.root.rmdir()
    with pytest.raises(ConfigError, match="каталог не существует"):
        load_config(lab.config_path)


def test_line_diff_modified_deleted_new_empty_and_binary():
    old = b"a = 1\nport = 8080\n"
    new = b"a = 1\nport = 9090\n"
    modified = line_diff("app.conf", old, new)
    assert "-port = 8080" in modified
    assert "+port = 9090" in modified
    assert "--- эталон/app.conf" in modified
    assert "+++ текущий/app.conf" in modified

    deleted = line_diff("app.conf", old, None)
    assert "+++ /dev/null" in deleted
    assert "-port = 8080" in deleted

    added = line_diff("new.conf", None, new)
    assert "--- /dev/null" in added
    assert "+port = 9090" in added

    assert "не содержит строк" in line_diff("empty.conf", None, b"")
    assert "Двоичные данные" in line_diff("blob.bin", b"\x00\x01", b"\x00\x02")
    assert line_diff("same.conf", old, old) == ""
