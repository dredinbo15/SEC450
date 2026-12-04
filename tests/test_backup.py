"""The backup service's script (docker/backup/backup.sh): settings from config.yaml, healthcheck."""
import os
import shutil
import subprocess
import time

import pytest
import yaml

from sec450.config import Config

from .conftest import ROOT

SCRIPT = ROOT / "docker" / "backup" / "backup.sh"
pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")


def run(*args: str, config, backups=None) -> subprocess.CompletedProcess:
    env = {**os.environ, "SEC450_CONFIG": str(config), "BACKUP_DIR": str(backups or config.parent / "none")}
    return subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True)  # noqa: S603,S607


def test_reads_the_same_settings_as_the_application(tmp_path):
    data = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    data["database"].update(host="db.internal", port=6543, name="logs", user="reader")
    data["backup"] = {"interval_hours": 6, "keep": 3}
    config = tmp_path / "config.yaml"
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    cfg = Config.model_validate(data)
    out = run("--check", config=config).stdout.strip()
    assert out == (f"host={cfg.database.host} port={cfg.database.port} name={cfg.database.name} "
                   f"user={cfg.database.user} interval_seconds={int(cfg.backup.interval_hours * 3600)} "
                   f"keep={cfg.backup.keep}")


def test_defaults_when_the_backup_section_is_missing(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("database:\n  host: postgres\n", encoding="utf-8")
    assert run("--check", config=config).stdout.strip().endswith("interval_seconds=86400 keep=7")


def test_healthy_only_while_the_newest_dump_is_recent(tmp_path):
    config = ROOT / "config.example.yaml"          # 24 h interval: healthy for 48 h after a dump
    backups = tmp_path / "backups"
    backups.mkdir()
    assert run("--healthy", config=config, backups=backups).returncode == 1      # no dump yet
    dump = backups / "sec450-20261204T000000Z.dump"
    dump.write_bytes(b"x")
    assert run("--healthy", config=config, backups=backups).returncode == 0
    old = time.time() - 49 * 3600
    os.utime(dump, (old, old))
    assert run("--healthy", config=config, backups=backups).returncode == 1
