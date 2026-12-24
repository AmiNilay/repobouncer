from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from repobouncer.server import security
from repobouncer.server.models import ApiToken, AuditLog, User
from repobouncer.server.security import RateLimiter, hash_password, hash_token, needs_rehash, verify_password
from tests.server.conftest import PASSWORD, make_client, register_login


def test_first_user_is_admin_then_registration_closed():
    c = make_client()  # registration disabled
    r = c.post("/api/v1/auth/register", json={"email": "root@example.com", "password": PASSWORD})
    assert r.status_code == 201 and r.json()["is_admin"] is True
    r = c.post("/api/v1/auth/register", json={"email": "x@example.com", "password": PASSWORD})
    assert r.status_code == 403


def test_open_registration_creates_normal_users(client, alice):
    r = client.post("/api/v1/auth/register", json={"email": "Bob@Example.com", "password": PASSWORD})
    assert r.status_code == 201 and r.json()["is_admin"] is False and r.json()["email"] == "bob@example.com"
    assert client.post("/api/v1/auth/register", json={"email": "bob@example.com", "password": PASSWORD}).status_code == 409


def test_weak_password_and_bad_email_rejected_without_echo(client):
    secret = "short"
    r = client.post("/api/v1/auth/register", json={"email": "a@example.com", "password": secret})
    assert r.status_code == 422 and secret not in r.text
    r = client.post("/api/v1/auth/register", json={"email": "not-an-email", "password": PASSWORD})
    assert r.status_code == 422 and "not-an-email" not in r.text


def test_login_failures_are_generic(client, alice):
    wrong = client.post("/api/v1/auth/login", json={"email": "alice@example.com", "password": "x" * 14})
    unknown = client.post("/api/v1/auth/login", json={"email": "ghost@example.com", "password": "x" * 14})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()  # no user enumeration


def test_login_rate_limit_and_retry_after():
    c = make_client(allow_registration=True, login_attempts_per_minute=3)
    register_login(c, "a@example.com")
    codes = [c.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "wrong-password-1"}).status_code
             for _ in range(6)]
    assert 429 in codes and codes[0] == 401
    blocked = c.post("/api/v1/auth/login", json={"email": "a@example.com", "password": PASSWORD})
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) >= 1


def test_protected_endpoints_require_valid_token(client, alice):
    for path in ("/api/v1/me", "/api/v1/repos", "/api/v1/dashboard/overview", "/api/v1/tokens", "/api/v1/audit"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer nope"}).status_code == 401
        assert client.get(path, headers={"Authorization": "Basic abc"}).status_code == 401
    assert client.get("/api/v1/me", headers=alice).json()["email"] == "alice@example.com"


def test_logout_revokes_session(client, alice):
    assert client.post("/api/v1/auth/logout", headers=alice).status_code == 204
    assert client.get("/api/v1/me", headers=alice).status_code == 401


def test_expired_session_rejected(client, alice):
    db = client.app.state.session_factory()
    row = db.scalar(select(ApiToken))
    row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    assert client.get("/api/v1/me", headers=alice).status_code == 401


def test_api_tokens_are_stored_hashed_and_shown_once(client, alice):
    r = client.post("/api/v1/tokens", json={"name": "ci"}, headers=alice)
    assert r.status_code == 201
    plain = r.json()["token"]
    db = client.app.state.session_factory()
    stored = [t.token_hash for t in db.scalars(select(ApiToken))]
    assert hash_token(plain) in stored and plain not in stored
    listing = client.get("/api/v1/tokens", headers=alice)
    assert plain not in listing.text and "token_hash" not in listing.text and "token" not in listing.json()[0]
    api = {"Authorization": f"Bearer {plain}"}
    assert client.get("/api/v1/me", headers=api).status_code == 200
    assert client.delete(f"/api/v1/tokens/{r.json()['id']}", headers=alice).status_code == 204
    assert client.get("/api/v1/me", headers=api).status_code == 401


def test_cannot_revoke_someone_elses_token(client, alice, bob):
    t = client.post("/api/v1/tokens", json={"name": "ci"}, headers=alice).json()
    assert client.delete(f"/api/v1/tokens/{t['id']}", headers=bob).status_code == 404


def test_audit_log_admin_only_and_never_contains_secrets(client, alice, bob):
    client.post("/api/v1/auth/login", json={"email": "alice@example.com", "password": "bad-password-123"})
    token = client.post("/api/v1/tokens", json={"name": "ci"}, headers=alice).json()["token"]
    assert client.get("/api/v1/audit", headers=bob).status_code == 403
    r = client.get("/api/v1/audit?limit=100", headers=alice)
    actions = {e["action"] for e in r.json()}
    assert {"register", "login", "login_failed", "token_created", "authz_denied"} <= actions
    assert PASSWORD not in r.text and "bad-password-123" not in r.text and token not in r.text
    db = client.app.state.session_factory()
    assert not any(token in (e.detail + e.target) for e in db.scalars(select(AuditLog)))


def test_password_hashing_properties():
    h1, h2 = hash_password(PASSWORD), hash_password(PASSWORD)
    assert h1 != h2 and PASSWORD not in h1
    assert verify_password(PASSWORD, h1) and not verify_password("wrong", h1)
    assert not verify_password(PASSWORD, "garbage") and not verify_password(PASSWORD, "md5$1$2$3$4$5")


def test_old_password_hash_works_and_is_upgraded_at_login(client, alice, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(security, "_SCRYPT_P", 1)  # the setting before it was strengthened
        old = hash_password(PASSWORD)
    assert old.startswith("scrypt$16384$8$1$") and needs_rehash(old)

    def stored(new=None):
        with client.app.state.session_factory() as db:
            user = db.scalar(select(User).where(User.email == "alice@example.com"))
            if new:
                user.password_hash = new
                db.commit()
            return user.password_hash

    def login(password):
        return client.post("/api/v1/auth/login", json={"email": "alice@example.com", "password": password}).status_code

    stored(old)
    assert login("wrong-password-1") == 401 and stored() == old
    assert login(PASSWORD) == 200
    upgraded = stored()
    assert upgraded.startswith("scrypt$16384$8$5$") and not needs_rehash(upgraded)
    assert login(PASSWORD) == 200 and stored() == upgraded  # upgraded once, not at every login


def test_rate_limiter_window():
    rl = RateLimiter(2, window_seconds=0.2)
    assert rl.check("k")[0] and rl.check("k")[0]
    allowed, retry = rl.check("k")
    assert not allowed and retry >= 1
    import time

    time.sleep(0.25)
    assert rl.check("k")[0]
    assert rl.check("other")[0]


@pytest.mark.parametrize("path", ["/docs", "/openapi.json", "/redoc"])
def test_docs_disabled_by_default(client, path):
    assert client.get(path).status_code == 404
