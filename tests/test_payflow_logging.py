from payflow_helpers import GOOD, events_of, register_and_login

from event_pipeline.schema import EventType


def test_every_request_becomes_a_web_request_event(client):
    c, _ = client
    c.get("/health")
    web = [e for e in events_of(c) if e.event_type == EventType.WEB_REQUEST]
    assert web[-1].target.resource_id == "/health"
    assert web[-1].metadata["status"] == 200


def test_successful_and_failed_logins_are_logged(client):
    c, _ = client
    register_and_login(c, **{"x-device-id": "DEV-NEW", "x-geo-country": "NL"})
    c.post("/auth/login", json={"email": GOOD["email"], "password": "wrong password!!"})

    logins = [e for e in events_of(c) if e.event_type == EventType.LOGIN]
    failures = [e for e in events_of(c) if e.event_type == EventType.LOGIN_FAILED]
    assert logins[0].source.device_id == "DEV-NEW"
    assert logins[0].source.country == "NL"
    assert failures[0].metadata["reason"] == "bad_credentials"


def test_password_never_appears_in_the_log(client):
    c, _ = client
    register_and_login(c)
    c.post("/auth/login", json={"email": GOOD["email"], "password": "my secret guess 1"})
    text = c.app.state.event_log.path.read_text()
    assert GOOD["password"] not in text
    assert "my secret guess 1" not in text


def test_sensitive_query_parameters_are_redacted(client):
    c, _ = client
    c.get("/health?password=hunter2&q=shoes")
    last = events_of(c)[-1]
    assert "hunter2" not in last.metadata["query"]
    assert "q=shoes" in last.metadata["query"]


def test_unknown_email_is_logged_only_as_a_hash(client):
    c, _ = client
    fake_login = {"email": "victim@example.com", "password": "anything12345"}  # gitleaks:allow
    c.post("/auth/login", json=fake_login)
    failure = [e for e in events_of(c) if e.event_type == EventType.LOGIN_FAILED][0]
    assert failure.actor.user_id.startswith("unknown:")
    assert "victim@example.com" not in c.app.state.event_log.path.read_text()


def test_logged_in_requests_name_the_user(client):
    c, _ = client
    register_and_login(c)
    c.get("/auth/me")
    last = events_of(c)[-1]
    assert last.actor.user_id.startswith("user-")
