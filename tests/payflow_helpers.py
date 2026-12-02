"""Small helpers shared by the PayFlow tests."""

GOOD = {"business_name": "Demo Shop", "email": "owner@example.com", "password": "correct horse 42"}


def register_and_login(c, **headers):
    c.post("/auth/register", json=GOOD)
    return c.post(
        "/auth/login", json={"email": GOOD["email"], "password": GOOD["password"]}, headers=headers
    )


def events_of(c):
    return c.app.state.event_log.read()


VALID_IBAN = "NL91ABNA0417164300"  # published example IBAN with a correct checksum
OTHER_IBAN = "DE89370400440532013000"


def api_key(c, mode="test"):
    key = c.post("/api-keys", json={"mode": mode}).json()["key"]
    return {"Authorization": f"Bearer {key}"}


def merchant_with_balance(c, amount_minor=50_000):
    """Register, log in, create an API key and take one payment. Returns API key headers."""
    register_and_login(c)
    headers = api_key(c)
    c.post("/v1/payments", json={"amount_minor": amount_minor}, headers=headers)
    return headers
