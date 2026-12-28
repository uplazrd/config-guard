from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from config_guard.config import Config, load_config

WEB = """# Учебная конфигурация веб-сервера
server {
    listen 8080;
    server_name config-guard.local;
    root /var/www/config-guard;
    access_log /var/log/config-guard/access.log;
}
"""

DATABASE = """[postgresql]
host = 127.0.0.1
port = 5432
database = training
max_connections = 100
"""

WORKER = """[worker]
queue = default
interval_seconds = 30
retries = 3
log_level = INFO
"""

CACHE = """[cache]
backend = memory
ttl_seconds = 300
max_items = 1000
"""

INITIAL = {
    "web.conf": WEB,
    "database.ini": DATABASE,
    "worker.cfg": WORKER,
}


def write_lf(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))


@dataclass
class Lab:
    tmp_path: Path
    root: Path
    state_dir: Path
    config_path: Path

    def write_config(
        self,
        *,
        telegram: bool = False,
        masks: list[str] | None = None,
        scan_interval: float = 0.2,
        debounce: float = 0.0,
        state_dir: Path | None = None,
        unknown_key: bool = False,
    ) -> None:
        data = {
            "watched": {
                "root": str(self.root),
                "masks": masks or ["*.conf", "*.ini", "*.cfg"],
            },
            "state_dir": str(self.state_dir if state_dir is None else state_dir),
            "scan_interval_seconds": scan_interval,
            "debounce_seconds": debounce,
            "telegram": {
                "enabled": telegram,
                "token_env": "TELEGRAM_BOT_TOKEN",
                "chat_id_env": "TELEGRAM_CHAT_ID",
            },
        }
        if unknown_key:
            data["unexpected"] = True
        write_lf(self.config_path, yaml.safe_dump(data, allow_unicode=True))

    def load(self, **kwargs) -> Config:
        self.write_config(**kwargs)
        return load_config(self.config_path)

    def file(self, rel: str) -> Path:
        return self.root / rel

    def read(self, rel: str) -> str:
        return self.file(rel).read_text(encoding="utf-8")


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    root = tmp_path / "configs"
    root.mkdir()
    for name, text in INITIAL.items():
        write_lf(root / name, text)
    obj = Lab(
        tmp_path=tmp_path,
        root=root,
        state_dir=tmp_path / "state",
        config_path=tmp_path / "config.yaml",
    )
    obj.write_config()
    return obj


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def apply_three_deviations(lab: Lab) -> None:
    write_lf(lab.file("web.conf"), WEB.replace("listen 8080;", "listen 9090;"))
    lab.file("database.ini").unlink()
    write_lf(lab.file("cache.cfg"), CACHE)
