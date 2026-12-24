from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from repobouncer.server import models  # noqa: F401
from repobouncer.server.db import Base

ROOT = Path(__file__).resolve().parents[2]


def _config(url: str, monkeypatch) -> Config:
    monkeypatch.setenv("REPOBOUNCER_DATABASE_URL", url)
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    return cfg


def test_upgrade_matches_models_and_downgrades(tmp_path, monkeypatch):
    url = f"sqlite:///{(tmp_path / 'm.db').as_posix()}"
    cfg = _config(url, monkeypatch)
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    tables = set(inspect(engine).get_table_names())
    assert {"users", "api_tokens", "repositories", "scans", "findings", "audit_log"} <= tables
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], f"models and migrations have drifted: {diff}"
    command.downgrade(cfg, "base")
    assert not ({"users", "scans"} & set(inspect(create_engine(url)).get_table_names()))


def test_app_runs_on_migrated_database(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from repobouncer.server.app import create_app
    from repobouncer.server.settings import Settings

    url = f"sqlite:///{(tmp_path / 'm2.db').as_posix()}"
    command.upgrade(_config(url, monkeypatch), "head")
    app = create_app(Settings(database_url=url), create_tables=False)
    with TestClient(app) as c:
        r = c.post("/api/v1/auth/register", json={"email": "m@example.com", "password": "correct-horse-battery-9"})
        assert r.status_code == 201
