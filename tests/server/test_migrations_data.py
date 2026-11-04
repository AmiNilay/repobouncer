"""Migrations must work on a database that already contains data, not just an empty one."""
from alembic import command
from sqlalchemy import create_engine, text

from tests.server.test_migrations import _config


def test_0002_upgrade_preserves_existing_scans(tmp_path, monkeypatch):
    url = f"sqlite:///{(tmp_path / 'old.db').as_posix()}"
    cfg = _config(url, monkeypatch)
    command.upgrade(cfg, "0001")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO users (id,email,password_hash,is_admin,created_at) VALUES (1,'a@b.co','x',1,'2026-01-01')"))
        conn.execute(text("INSERT INTO repositories (id,owner_id,name,provider,created_at) VALUES (1,1,'r','local','2026-01-01')"))
        conn.execute(text(
            "INSERT INTO scans (id,repo_id,created_at,staged_only,policy_passed,scanners_run,scanners_failed,"
            "duration_seconds,files_scanned,total_findings,critical_count,high_count,medium_count,low_count,info_count)"
            " VALUES (1,1,'2026-01-01',0,1,'[]','{}',0,0,0,0,0,0,0,0)"))
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT trigger FROM scans WHERE id=1")).scalar() == "upload"
