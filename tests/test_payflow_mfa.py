import pyotp
from payflow_helpers import GOOD, events_of, register_and_login

from event_pipeline.schema import EventType


def enable_mfa(c):
    secret = c.post("/auth/mfa/setup").json()["secret"]
    code = pyotp.TOTP(secret).now()
    assert c.post("/auth/mfa/enable", json={"code": code}).status_code == 200
    return secret


def test_enable_mfa_needs_a_valid_code(client):
    c, _ = client
    register_and_login(c)
    c.post("/auth/mfa/setup")
    assert c.post("/auth/mfa/enable", json={"code": "000000"}).status_code == 400


def test_login_requires_code_once_mfa_is_enabled(client):
    c, _ = client
    register_and_login(c)
    secret = enable_mfa(c)
    c.post("/auth/logout")

    creds = {"email": GOOD["email"], "password": GOOD["password"]}
    assert c.post("/auth/login", json=creds).status_code == 401
    assert c.post("/auth/login", json={**creds, "mfa_code": "123456"}).status_code == 401
    good = {**creds, "mfa_code": pyotp.TOTP(secret).now()}
    assert c.post("/auth/login", json=good).status_code == 200


def test_mfa_change_is_logged(client):
    c, _ = client
    register_and_login(c)
    enable_mfa(c)
    changes = [e for e in events_of(c) if e.event_type == EventType.MFA_CHANGED]
    assert len(changes) == 1
    assert changes[0].metadata["action"] == "enabled"


def test_disabling_mfa_needs_a_valid_code(client):
    c, _ = client
    register_and_login(c)
    secret = enable_mfa(c)
    assert c.post("/auth/mfa/disable", json={"code": "000000"}).status_code == 400
    code = pyotp.TOTP(secret).now()
    assert c.post("/auth/mfa/disable", json={"code": code}).status_code == 200
