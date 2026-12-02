from payflow_helpers import events_of, merchant_with_balance

from event_pipeline.schema import EventType


def test_payment_increases_balance_and_is_logged(client):
    c, _ = client
    merchant_with_balance(c, 50_000)
    assert c.get("/balance").json()["balance_minor"] == 50_000
    assert any(e.event_type == EventType.PAYMENT for e in events_of(c))


def test_payment_needs_an_api_key(client):
    c, _ = client
    assert c.post("/v1/payments", json={"amount_minor": 100}).status_code == 401


def test_negative_or_huge_amounts_are_rejected(client):
    c, _ = client
    headers = merchant_with_balance(c)
    assert c.post("/v1/payments", json={"amount_minor": -5}, headers=headers).status_code == 422
    huge = {"amount_minor": 10**12}
    assert c.post("/v1/payments", json=huge, headers=headers).status_code == 422


def test_refund_cannot_exceed_what_is_left(client):
    c, _ = client
    headers = merchant_with_balance(c, 10_000)
    assert (
        c.post("/v1/payments/1/refund", json={"amount_minor": 4_000}, headers=headers).status_code
        == 200
    )
    assert (
        c.post("/v1/payments/1/refund", json={"amount_minor": 7_000}, headers=headers).status_code
        == 400
    )
    assert c.get("/balance").json()["balance_minor"] == 6_000
