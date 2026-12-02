"""Small helpers shared by the PayFlow tests."""

GOOD = {"business_name": "Demo Shop", "email": "owner@example.com", "password": "correct horse 42"}


def register_and_login(c, **headers):
    c.post("/auth/register", json=GOOD)
    return c.post(
        "/auth/login", json={"email": GOOD["email"], "password": GOOD["password"]}, headers=headers
    )


def events_of(c):
    return c.app.state.event_log.read()
