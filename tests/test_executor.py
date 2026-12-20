from datetime import datetime

from sqlalchemy import select

from attack_simulator.generator import account_takeover, normal_day
from correlation_engine.correlate import correlate
from detection_engine.rules import build_profiles, run_rules
from incident_response.executor import execute_approved
from incident_response.playbook import run_playbook
from payflow_lab.models import Payout
from payflow_lab.payouts import hold_pending_payouts, reject_payout, release_payout
from risk_engine.score import calculate_risk
from tests.payflow_helpers import VALID_IBAN, merchant_with_balance

DAY = datetime(2026, 10, 14)


def _incident():
    profiles = build_profiles(normal_day(DAY))
    alerts = []
    for event in account_takeover(DAY.replace(hour=14, minute=5)):
        alerts.extend(run_rules(event, profiles))
    return correlate(alerts)[0]


def _pending_payout(client):
    """Set up a merchant with one pending payout. Returns (merchant_id, payout_id)."""
    c, TestSession = client
    merchant_with_balance(c, 50_000)
    c.put("/payout-account", json={"iban": VALID_IBAN, "holder_name": "Demo Shop"})
    created = c.post("/payouts", json={"amount_minor": 40_000}).json()
    assert created["status"] == "pending"

    db = TestSession()
    try:
        merchant_id = db.scalar(select(Payout.merchant_id))
    finally:
        db.close()
    return merchant_id, created["id"]


def test_approved_hold_actually_holds_the_payout(client):
    c, TestSession = client
    merchant_id, _ = _pending_payout(client)

    audit = run_playbook(_incident(), calculate_risk(_incident())[0])

    db = TestSession()
    try:
        execute_approved(audit, {"HOLD_PAYOUT"}, db, merchant_id)
    finally:
        db.close()

    # The payout is really held in the lab now: money cannot leave.
    assert c.get("/payouts").json()[0]["status"] == "held"
    hold = next(e for e in audit if e["action"] == "HOLD_PAYOUT")
    assert hold["status"] == "EXECUTED"
    assert "held 1" in hold["result"]


def test_unapproved_dangerous_steps_stay_pending(client):
    c, TestSession = client
    merchant_id, _ = _pending_payout(client)

    audit = run_playbook(_incident(), calculate_risk(_incident())[0])

    db = TestSession()
    try:
        execute_approved(audit, set(), db, merchant_id)  # nothing approved
    finally:
        db.close()

    # Nothing approved -> payout untouched, dangerous steps still pending.
    assert c.get("/payouts").json()[0]["status"] == "pending"
    hold = next(e for e in audit if e["action"] == "HOLD_PAYOUT")
    assert hold["status"] == "PENDING_APPROVAL"


def test_hold_release_reject_functions(client):
    c, TestSession = client
    merchant_id, payout_id = _pending_payout(client)

    db = TestSession()
    try:
        assert hold_pending_payouts(db, merchant_id) == 1  # pending -> held
        assert release_payout(db, payout_id) is True  # held -> released
        assert reject_payout(db, payout_id) is False  # released is not pending/held
    finally:
        db.close()
