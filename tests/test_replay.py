import json

from fastapi.testclient import TestClient
from payflow_helpers import events_of

from attack_simulator import replay
from event_pipeline.schema import EventType
from payflow_lab import app as app_module


def factory_for(c):
    """Same app and database as the test client, but one client (cookie jar) per person."""
    return lambda headers: TestClient(c.app, headers=headers)


def test_takeover_produces_the_whole_chain_in_order(client, tmp_path):
    c, _ = client
    labels = tmp_path / "labels.jsonl"
    result = replay.takeover(factory_for(c), labels)

    attacker_events = [e for e in events_of(c) if e.source.device_id == "DEV-EVIL"]
    chain = [
        e.event_type
        for e in attacker_events
        if e.event_type != EventType.WEB_REQUEST and e.event_type != EventType.LOGIN_FAILED
    ]
    assert chain == [
        EventType.LOGIN,
        EventType.MFA_CHANGED,
        EventType.API_KEY_CREATED,
        EventType.PAYOUT_ACCOUNT_CHANGED,
        EventType.PAYOUT_REQUESTED,
    ]
    assert all(e.source.ip == "203.0.113.66" and e.source.country == "BR" for e in attacker_events)
    assert result["amount_minor"] == 12_000 + 25_500 + 8_250

    label = json.loads(labels.read_text())
    assert label["scenario"] == "takeover_to_payout"


def test_spray_hits_many_accounts_without_any_lockout(client):
    c, _ = client
    replay.spray(factory_for(c), accounts=12)
    failures = [e for e in events_of(c) if e.event_type == EventType.LOGIN_FAILED]
    assert len(failures) == 12
    assert len({e.actor.user_id for e in failures}) == 12  # 12 different accounts
    assert {e.metadata["reason"] for e in failures} == {"bad_credentials"}  # never "locked"


def test_sqli_probe_needs_the_vulnerable_route_and_triggers_finguard(client):
    from detection_engine.rules import run_rules

    c, _ = client
    c.app.include_router(app_module.lab_search.vulnerable_router)
    replay.sqli(factory_for(c))
    alerts = [a.alert_type for e in events_of(c) for a in run_rules(e, {})]
    assert "SQL_INJECTION_ATTEMPT" in alerts
