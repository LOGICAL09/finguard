from payflow_helpers import events_of, register_and_login
from sqlalchemy import select

from event_pipeline.schema import EventType
from payflow_lab.models import ApiKey


def test_key_is_shown_once_and_stored_only_as_hash(client):
    c, Session = client
    register_and_login(c)
    created = c.post("/api-keys", json={"mode": "live"}).json()
    assert created["key"].startswith("live_")

    with Session() as db:
        stored = db.scalar(select(ApiKey))
    assert created["key"] not in stored.key_hash
    listed = c.get("/api-keys").json()
    assert "key" not in listed[0]  # the list never shows the full key


def test_key_works_until_revoked(client):
    c, _ = client
    register_and_login(c)
    created = c.post("/api-keys", json={"mode": "test"}).json()
    auth = {"Authorization": f"Bearer {created['key']}"}
    assert c.get("/v1/ping", headers=auth).status_code == 200
    c.delete(f"/api-keys/{created['id']}")
    assert c.get("/v1/ping", headers=auth).status_code == 401


def test_wrong_or_missing_key_is_rejected(client):
    c, _ = client
    assert c.get("/v1/ping").status_code == 401
    assert c.get("/v1/ping", headers={"Authorization": "Bearer live_fake"}).status_code == 401


def test_merchant_cannot_revoke_another_merchants_key(client):
    c, _ = client
    register_and_login(c)
    key_id = c.post("/api-keys", json={"mode": "test"}).json()["id"]
    c.post("/auth/logout")

    other = {"business_name": "Other Shop", "email": "other@example.com", "password": "x" * 12}
    c.post("/auth/register", json=other)
    c.post("/auth/login", json={"email": other["email"], "password": other["password"]})
    assert c.delete(f"/api-keys/{key_id}").status_code == 404


def test_key_creation_is_logged_without_the_key(client):
    c, _ = client
    register_and_login(c)
    raw = c.post("/api-keys", json={"mode": "live"}).json()["key"]
    created = [e for e in events_of(c) if e.event_type == EventType.API_KEY_CREATED]
    assert len(created) == 1
    assert raw not in created[0].model_dump_json()
