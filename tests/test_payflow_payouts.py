import pyotp
from payflow_helpers import OTHER_IBAN, VALID_IBAN, events_of, merchant_with_balance

from event_pipeline.schema import EventType


def set_account(c, value=VALID_IBAN, **extra):
    return c.put("/payout-account", json={"iban": value, "holder_name": "Demo Shop BV", **extra})


def test_invalid_iban_is_rejected(client):
    c, _ = client
    merchant_with_balance(c)
    assert set_account(c, "NL92ABNA0417164300").status_code == 422


def test_full_iban_is_never_stored_or_logged(client):
    c, Session = client
    merchant_with_balance(c)
    assert set_account(c).json()["iban_last4"] == "4300"

    log_text = c.app.state.event_log.path.read_text()
    assert VALID_IBAN not in log_text
    from sqlalchemy import select

    from payflow_lab.models import PayoutAccount

    with Session() as db:
        stored = db.scalar(select(PayoutAccount))
    assert VALID_IBAN not in stored.iban_hash


def test_iban_change_is_logged_with_first_account_flag(client):
    c, _ = client
    merchant_with_balance(c)
    set_account(c)
    set_account(c, OTHER_IBAN)
    changes = [e for e in events_of(c) if e.event_type == EventType.PAYOUT_ACCOUNT_CHANGED]
    assert [e.metadata["first_account"] for e in changes] == [True, False]
    assert changes[0].metadata["iban_hash"] != changes[1].metadata["iban_hash"]


def test_iban_change_needs_mfa_code_when_mfa_is_on(client):
    c, _ = client
    merchant_with_balance(c)
    secret = c.post("/auth/mfa/setup").json()["secret"]
    c.post("/auth/mfa/enable", json={"code": pyotp.TOTP(secret).now()})
    assert set_account(c).status_code == 401
    assert set_account(c, mfa_code=pyotp.TOTP(secret).now()).status_code == 200


def test_payout_needs_an_account_and_enough_balance(client):
    c, _ = client
    merchant_with_balance(c, 10_000)
    assert c.post("/payouts", json={"amount_minor": 5_000}).status_code == 400  # no account
    set_account(c)
    assert c.post("/payouts", json={"amount_minor": 20_000}).status_code == 400  # too much
    created = c.post("/payouts", json={"amount_minor": 6_000})
    assert created.status_code == 201
    assert created.json()["status"] == "pending"
    assert c.get("/balance").json()["balance_minor"] == 4_000


def test_payout_request_is_logged_with_amount_and_iban_hash(client):
    c, _ = client
    merchant_with_balance(c, 10_000)
    set_account(c)
    c.post("/payouts", json={"amount_minor": 6_000})
    payout = [e for e in events_of(c) if e.event_type == EventType.PAYOUT_REQUESTED][0]
    assert payout.metadata["amount_minor"] == 6_000
    assert len(payout.metadata["iban_hash"]) == 64
